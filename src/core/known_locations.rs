//! Knowledge base of application-specific locations for well-known software.
//!
//! A *known location* is a directory that a specific product always creates (for example
//! `%APPDATA%\Code` for Visual Studio Code). It is one of the strongest identification
//! signals, but it never acts alone: the scanner only uses it for applications whose name
//! matches the product, and only together with the safety policy (shared system folders such
//! as `WindowsApps` are never candidates).
//!
//! `user_data` marks locations that hold personal settings, profiles or documents. They
//! are reported with a warning and are never preselected for cleanup.

use crate::core::matching::Identity;
use crate::models::application::normalize_name;
use crate::utils::winpath;
use crate::windows::filesystem::KnownPaths;

/// Base directory of a known location.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KnownRoot {
    ProgramFiles,
    ProgramFilesX86,
    ProgramData,
    AppDataRoaming,
    AppDataLocal,
    AppDataLocalLow,
    UserProfile,
}

impl KnownRoot {
    /// Base path for the root in the current layout.
    pub fn base(self, known: &KnownPaths) -> Option<String> {
        let path = match self {
            KnownRoot::ProgramFiles => known.program_files.as_ref(),
            KnownRoot::ProgramFilesX86 => known.program_files_x86.as_ref(),
            KnownRoot::ProgramData => known.program_data.as_ref(),
            KnownRoot::AppDataRoaming => known.app_data_roaming.as_ref(),
            KnownRoot::AppDataLocal => known.app_data_local.as_ref(),
            KnownRoot::AppDataLocalLow => known.app_data_local_low.as_ref(),
            KnownRoot::UserProfile => known.user_profile.as_ref(),
        };
        path.map(|p| p.to_string_lossy().to_string())
    }

    pub const fn label(self) -> &'static str {
        match self {
            KnownRoot::ProgramFiles => "%ProgramFiles%",
            KnownRoot::ProgramFilesX86 => "%ProgramFiles(x86)%",
            KnownRoot::ProgramData => "%ProgramData%",
            KnownRoot::AppDataRoaming => "%APPDATA%",
            KnownRoot::AppDataLocal => "%LOCALAPPDATA%",
            KnownRoot::AppDataLocalLow => "%USERPROFILE%\\AppData\\LocalLow",
            KnownRoot::UserProfile => "%USERPROFILE%",
        }
    }
}

/// One application-specific directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KnownLocation {
    pub root: KnownRoot,
    /// Path relative to the root (backslashes).
    pub path: &'static str,
    /// The directory holds personal settings, profiles or documents.
    pub user_data: bool,
}

/// A product with its aliases, executables and known locations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KnownApp {
    pub name: &'static str,
    pub publisher: Option<&'static str>,
    /// Lower-case names/prefixes that identify the product in an application name.
    pub aliases: &'static [&'static str],
    pub exe_names: &'static [&'static str],
    /// Directory names of typical installation directories (leaf names).
    pub install_dirs: &'static [&'static str],
    pub locations: &'static [KnownLocation],
}

const fn loc(root: KnownRoot, path: &'static str, user_data: bool) -> KnownLocation {
    KnownLocation {
        root,
        path,
        user_data,
    }
}

macro_rules! app {
    ($name:expr, $publisher:expr, $aliases:expr, $exe:expr, $dirs:expr, [$($loc:expr),* $(,)?]) => {
        KnownApp {
            name: $name,
            publisher: $publisher,
            aliases: $aliases,
            exe_names: $exe,
            install_dirs: $dirs,
            locations: &[$($loc),*],
        }
    };
}

/// The knowledge base. Keep entries alphabetical by name.
pub const KNOWN_APPS: &[KnownApp] = &[
    app!(
        "7-Zip",
        Some("Igor Pavlov"),
        &["7-zip", "7zip", "7 zip"],
        &["7z.exe", "7zfm.exe", "7zg.exe"],
        &["7-Zip"],
        [
            loc(KnownRoot::ProgramFiles, "7-Zip", false),
            loc(KnownRoot::ProgramFilesX86, "7-Zip", false)
        ]
    ),
    app!(
        "Adobe Acrobat Reader",
        Some("Adobe"),
        &["adobe acrobat", "acrobat reader", "adobe reader"],
        &["acrord32.exe", "acrobat.exe"],
        &["Adobe"],
        [
            loc(
                KnownRoot::ProgramFilesX86,
                r"Adobe\Acrobat Reader DC",
                false
            ),
            loc(KnownRoot::ProgramFiles, r"Adobe\Acrobat DC", false),
            loc(KnownRoot::AppDataRoaming, r"Adobe\Acrobat", true),
            loc(KnownRoot::AppDataLocal, r"Adobe\Acrobat", true)
        ]
    ),
    app!(
        "CCleaner",
        Some("Piriform"),
        &["ccleaner"],
        &["ccleaner.exe", "ccleaner64.exe"],
        &["CCleaner"],
        [
            loc(KnownRoot::ProgramFiles, "CCleaner", false),
            loc(KnownRoot::AppDataLocal, r"Piriform\CCleaner", false)
        ]
    ),
    app!(
        "Discord",
        Some("Discord"),
        &["discord"],
        &["discord.exe", "update.exe"],
        &["Discord", "DiscordCanary", "DiscordPTB"],
        [
            loc(KnownRoot::AppDataLocal, "Discord", true),
            loc(KnownRoot::AppDataRoaming, "discord", true),
            loc(KnownRoot::ProgramFiles, "Discord", false)
        ]
    ),
    app!(
        "Docker Desktop",
        Some("Docker"),
        &["docker desktop", "docker"],
        &["docker desktop.exe", "com.docker.backend.exe"],
        &["Docker"],
        [
            loc(KnownRoot::ProgramFiles, "Docker", false),
            loc(KnownRoot::ProgramData, "DockerDesktop", false),
            loc(KnownRoot::AppDataLocal, "Docker", true),
            loc(KnownRoot::AppDataRoaming, "Docker", true),
            loc(KnownRoot::AppDataRoaming, "Docker Desktop", true)
        ]
    ),
    app!(
        "Dropbox",
        Some("Dropbox"),
        &["dropbox"],
        &["dropbox.exe"],
        &["Dropbox"],
        [
            loc(KnownRoot::ProgramFiles, "Dropbox", false),
            loc(KnownRoot::AppDataLocal, "Dropbox", true),
            loc(KnownRoot::AppDataRoaming, "Dropbox", true)
        ]
    ),
    app!(
        "Everything",
        Some("voidtools"),
        &["everything"],
        &["everything.exe"],
        &["Everything"],
        [
            loc(KnownRoot::ProgramFiles, "Everything", false),
            loc(KnownRoot::ProgramFilesX86, "Everything", false),
            loc(KnownRoot::AppDataLocal, "Everything", true)
        ]
    ),
    app!(
        "Git",
        Some("Git for Windows"),
        &["git for windows", "git"],
        &["git.exe", "git-gui.exe", "gitk.exe", "bash.exe"],
        &["Git"],
        [
            loc(KnownRoot::ProgramFiles, "Git", false),
            loc(KnownRoot::ProgramFilesX86, "Git", false)
        ]
    ),
    app!(
        "GitHub Desktop",
        Some("GitHub"),
        &["github desktop"],
        &["githubdesktop.exe"],
        &["GitHub Desktop"],
        [
            loc(KnownRoot::ProgramFilesX86, "GitHub Desktop", false),
            loc(KnownRoot::AppDataLocal, "GitHubDesktop", true),
            loc(KnownRoot::AppDataRoaming, "GitHub Desktop", true)
        ]
    ),
    app!(
        "Google Chrome",
        Some("Google"),
        &["google chrome", "chrome"],
        &["chrome.exe"],
        &["Chrome"],
        [
            loc(KnownRoot::ProgramFiles, r"Google\Chrome", false),
            loc(KnownRoot::ProgramFilesX86, r"Google\Chrome", false),
            loc(KnownRoot::ProgramData, r"Google", false),
            loc(KnownRoot::AppDataLocal, r"Google\Chrome", true)
        ]
    ),
    app!(
        "Microsoft Teams",
        Some("Microsoft"),
        &["microsoft teams", "teams", "teams machine-wide installer"],
        &["teams.exe", "msteams.exe"],
        &["Teams", "Microsoft Teams"],
        [
            loc(KnownRoot::ProgramFilesX86, "Teams", false),
            loc(KnownRoot::ProgramFiles, r"WindowsApps", false),
            loc(KnownRoot::AppDataRoaming, r"Microsoft\Teams", true),
            loc(KnownRoot::AppDataLocal, r"Microsoft\Teams", true),
            loc(KnownRoot::AppDataLocal, "Packages", true)
        ]
    ),
    app!(
        "Mozilla Firefox",
        Some("Mozilla"),
        &["mozilla firefox", "firefox"],
        &["firefox.exe"],
        &["Mozilla Firefox"],
        [
            loc(KnownRoot::ProgramFiles, "Mozilla Firefox", false),
            loc(KnownRoot::ProgramFilesX86, "Mozilla Firefox", false),
            loc(KnownRoot::ProgramData, "Mozilla", false),
            loc(KnownRoot::AppDataLocal, r"Mozilla\Firefox", true),
            loc(KnownRoot::AppDataRoaming, r"Mozilla\Firefox", true)
        ]
    ),
    app!(
        "Node.js",
        Some("OpenJS Foundation"),
        &["node.js", "nodejs", "node"],
        &["node.exe", "npm.exe", "npx.exe"],
        &["nodejs"],
        [
            loc(KnownRoot::ProgramFiles, "nodejs", false),
            loc(KnownRoot::ProgramFilesX86, "nodejs", false),
            loc(KnownRoot::AppDataRoaming, "npm", true),
            loc(KnownRoot::AppDataLocal, "npm-cache", false)
        ]
    ),
    app!(
        "Notepad++",
        Some("Don Ho"),
        &["notepad++", "notepad plus plus", "notepadplusplus"],
        &["notepad++.exe"],
        &["Notepad++"],
        [
            loc(KnownRoot::ProgramFiles, "Notepad++", false),
            loc(KnownRoot::ProgramFilesX86, "Notepad++", false),
            loc(KnownRoot::AppDataRoaming, "Notepad++", true)
        ]
    ),
    app!(
        "OBS Studio",
        Some("OBS Project"),
        &["obs studio", "obs"],
        &["obs64.exe", "obs32.exe"],
        &["obs-studio"],
        [
            loc(KnownRoot::ProgramFiles, "obs-studio", false),
            loc(KnownRoot::AppDataRoaming, "obs-studio", true),
            loc(KnownRoot::AppDataLocal, "obs-studio", false)
        ]
    ),
    app!(
        "Python",
        Some("Python Software Foundation"),
        &["python"],
        &["python.exe", "pythonw.exe", "pip.exe"],
        &["Python", "Python3", "Python31", "Python32", "Python33"],
        [
            loc(KnownRoot::ProgramFilesX86, "Python", false),
            loc(KnownRoot::AppDataLocal, r"Programs\Python", true),
            loc(KnownRoot::AppDataLocal, "pip", true),
            loc(KnownRoot::AppDataRoaming, "Python", true)
        ]
    ),
    app!(
        "Slack",
        Some("Slack Technologies"),
        &["slack"],
        &["slack.exe"],
        &["Slack"],
        [
            loc(KnownRoot::AppDataLocal, "slack", true),
            loc(KnownRoot::AppDataRoaming, "Slack", true),
            loc(KnownRoot::ProgramFiles, "Slack", false)
        ]
    ),
    app!(
        "Spotify",
        Some("Spotify"),
        &["spotify"],
        &["spotify.exe"],
        &["Spotify"],
        [
            loc(KnownRoot::AppDataRoaming, "Spotify", true),
            loc(KnownRoot::AppDataLocal, "Spotify", true),
            loc(KnownRoot::ProgramFilesX86, "Spotify", false)
        ]
    ),
    app!(
        "Telegram Desktop",
        Some("Telegram"),
        &["telegram desktop", "telegram"],
        &["telegram.exe"],
        &["Telegram Desktop"],
        [
            loc(KnownRoot::ProgramFilesX86, "Telegram Desktop", false),
            loc(KnownRoot::ProgramFiles, "Telegram Desktop", false),
            loc(KnownRoot::AppDataRoaming, "Telegram Desktop", true)
        ]
    ),
    app!(
        "VLC",
        Some("VideoLAN"),
        &["vlc", "videolan", "vlc media player"],
        &["vlc.exe"],
        &["VideoLAN", "VLC"],
        [
            loc(KnownRoot::ProgramFilesX86, "VideoLAN", false),
            loc(KnownRoot::ProgramFiles, "VideoLAN", false),
            loc(KnownRoot::ProgramData, "VideoLAN", false),
            loc(KnownRoot::AppDataRoaming, "vlc", false)
        ]
    ),
    app!(
        "Visual Studio Code",
        Some("Microsoft"),
        &["visual studio code", "vs code", "vscode"],
        &["code.exe"],
        &["Microsoft VS Code"],
        [
            loc(KnownRoot::ProgramFiles, "Microsoft VS Code", false),
            loc(
                KnownRoot::AppDataLocal,
                r"Programs\Microsoft VS Code",
                false
            ),
            loc(KnownRoot::AppDataRoaming, "Code", true),
            loc(KnownRoot::UserProfile, ".vscode", true)
        ]
    ),
    app!(
        "WhatsApp",
        Some("WhatsApp"),
        &["whatsapp"],
        &["whatsapp.exe"],
        &["WhatsApp"],
        [
            loc(KnownRoot::AppDataLocal, "WhatsApp", true),
            loc(KnownRoot::ProgramFiles, "WhatsApp", false),
            loc(KnownRoot::ProgramFiles, "WindowsApps", false)
        ]
    ),
    app!(
        "Zoom",
        Some("Zoom Video Communications"),
        &["zoom workplace", "zoom", "zoom rooms"],
        &["zoom.exe"],
        &["Zoom"],
        [
            loc(KnownRoot::ProgramFiles, "Zoom", false),
            loc(KnownRoot::ProgramFilesX86, "Zoom", false),
            loc(KnownRoot::AppDataRoaming, "Zoom", true),
            loc(KnownRoot::ProgramData, "Zoom", true)
        ]
    ),
];

/// All known products.
pub fn known_apps() -> &'static [KnownApp] {
    KNOWN_APPS
}

/// Known products whose alias matches `identity`'s application name.
pub fn find_apps(identity: &Identity) -> Vec<&'static KnownApp> {
    KNOWN_APPS
        .iter()
        .filter(|app| alias_matches(app, &identity.normalized_name))
        .collect()
}

/// Find a known product by user-provided text (ad-hoc scans).
pub fn find_app_by_text(text: &str) -> Vec<&'static KnownApp> {
    let normalized = normalize_name(text);
    if normalized.is_empty() {
        return Vec::new();
    }
    KNOWN_APPS
        .iter()
        .filter(|app| {
            alias_matches(app, &normalized)
                || app
                    .aliases
                    .iter()
                    .any(|alias| normalize_name(alias) == normalized)
        })
        .collect()
}

/// An alias matches when it equals the name or appears as a whole-word sequence inside it
/// (`zoom` matches "Zoom Workplace" but not "Zoomify").
pub fn alias_matches(app: &KnownApp, normalized_name: &str) -> bool {
    app.aliases.iter().any(|alias| {
        let alias = normalize_name(alias);
        if alias.is_empty() {
            return false;
        }
        let alias_words: Vec<&str> = alias.split(' ').filter(|w| !w.is_empty()).collect();
        let name_words: Vec<&str> = normalized_name
            .split(' ')
            .filter(|w| !w.is_empty())
            .collect();
        if alias_words.len() > name_words.len() {
            return false;
        }
        name_words
            .windows(alias_words.len())
            .any(|window| window == alias_words.as_slice())
    })
}

/// Result of a known-location match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownLocationMatch {
    pub app_name: &'static str,
    pub root: KnownRoot,
    pub path: &'static str,
    /// True when the path is the location itself or a sub directory of it.
    pub user_data: bool,
}

/// Check whether `path_key` (canonical key) is one of the known locations of `apps`.
pub fn match_known_location<'a>(
    apps: &[&'a KnownApp],
    path_key: &str,
    known: &KnownPaths,
) -> Option<(KnownLocationMatch, &'a KnownApp)> {
    for app in apps {
        for location in app.locations {
            let Some(base) = location.root.base(known) else {
                continue;
            };
            let full = winpath::join(&[&base, location.path]);
            let key = winpath::key(&full);
            if winpath::is_within(path_key, &key) {
                return Some((
                    KnownLocationMatch {
                        app_name: app.name,
                        root: location.root,
                        path: location.path,
                        user_data: location.user_data,
                    },
                    app,
                ));
            }
        }
    }
    None
}

/// Whether `dir_name` (leaf of an install location) is a documented install directory of `app`.
pub fn is_known_install_dir(app: &KnownApp, dir_name: &str) -> bool {
    let lower = dir_name.trim().to_lowercase();
    app.install_dirs
        .iter()
        .any(|dir| dir.to_lowercase() == lower)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::windows::filesystem::KnownPaths;

    #[test]
    fn aliases_match_whole_words() {
        let identity = Identity::adhoc("Zoom Workplace", None, None, vec![]);
        let apps = find_apps(&identity);
        assert_eq!(apps.len(), 1);
        assert_eq!(apps[0].name, "Zoom");
        assert!(
            find_apps(&Identity::adhoc("Zoomify", None, None, vec![])).is_empty(),
            "partial words do not match"
        );
        let code = find_apps(&Identity::adhoc(
            "Microsoft Visual Studio Code",
            None,
            None,
            vec![],
        ));
        assert_eq!(code[0].name, "Visual Studio Code");
        let git = find_apps(&Identity::adhoc("Git version 2.43.0", None, None, vec![]));
        assert_eq!(git[0].name, "Git", "'git' is a whole word");
        assert!(find_app_by_text("vs code")[0].name == "Visual Studio Code");
        assert!(find_app_by_text("   ").is_empty());
        assert!(KNOWN_APPS.len() >= 20);
    }

    #[test]
    fn known_locations_resolve_against_layout() {
        let known = KnownPaths::windows_layout();
        let identity = Identity::adhoc("Visual Studio Code", None, None, vec![]);
        let apps = find_apps(&identity);
        let (hit, _) = match_known_location(
            &apps,
            &winpath::key(r"C:\Users\user\AppData\Roaming\Code\User\settings.json"),
            &known,
        )
        .unwrap();
        assert_eq!(hit.path, "Code");
        assert!(hit.user_data);
        assert_eq!(hit.root, KnownRoot::AppDataRoaming);
        let chrome = find_apps(&Identity::adhoc("Google Chrome", None, None, vec![]));
        assert!(match_known_location(
            &chrome,
            &winpath::key(r"C:\Program Files\Google\Chrome\Application"),
            &known
        )
        .is_some());
        assert!(
            match_known_location(
                &chrome,
                &winpath::key(r"C:\Program Files\Google\ChromeUpd"),
                &known
            )
            .is_none(),
            "sibling folders do not match"
        );
        assert!(match_known_location(
            &chrome,
            &winpath::key(r"C:\Users\user\AppData\Local\Google\Chrome\User Data"),
            &known
        )
        .is_some_and(|(m, _)| m.user_data));
        let teams = find_apps(&Identity::adhoc("Microsoft Teams", None, None, vec![]));
        let teams_match = match_known_location(
            &teams,
            &winpath::key(r"C:\Program Files\WindowsApps\MSTeams_1.0.0.0_x64__8wekyb3d8bbwe"),
            &known,
        );
        assert!(
            teams_match.is_some(),
            "the match is reported; the safety policy protects WindowsApps"
        );
        assert!(KnownRoot::UserProfile
            .base(&known)
            .unwrap()
            .ends_with("user"));
    }

    #[test]
    fn install_dirs_and_publishers() {
        let app = KNOWN_APPS.iter().find(|app| app.name == "7-Zip").unwrap();
        assert!(is_known_install_dir(app, "7-zip"));
        assert!(!is_known_install_dir(app, "7-Zip Ninja"));
        assert!(KNOWN_APPS.iter().all(|app| !app.aliases.is_empty()
            && !app.exe_names.is_empty()
            && !app.locations.is_empty()));
        let names: Vec<_> = KNOWN_APPS.iter().map(|a| a.name).collect();
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(names, sorted, "entries are sorted by name");
    }
}
