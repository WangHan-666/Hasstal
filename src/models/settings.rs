//! User preferences. Stored as JSON in the settings table; every field has a default so
//! that older or partial settings documents load without errors.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Visual theme.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Theme {
    #[default]
    Dark,
    Light,
    System,
}

/// Interface language.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Language {
    English,
    SimplifiedChinese,
    #[default]
    Indonesian,
}

/// General behaviour.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct GeneralSettings {
    pub theme: Theme,
    pub language: Language,
    /// Refresh the installed application list when the application starts.
    pub refresh_on_startup: bool,
    /// Ask for a typed application name before large cleanups.
    pub confirm_large_cleanups_by_name: bool,
    /// Treat a cleanup above this many bytes as "large".
    pub large_cleanup_threshold_mb: u64,
}

impl Default for GeneralSettings {
    fn default() -> Self {
        GeneralSettings {
            theme: Theme::Dark,
            language: Language::Indonesian,
            refresh_on_startup: true,
            confirm_large_cleanups_by_name: true,
            large_cleanup_threshold_mb: 500,
        }
    }
}

/// Scanner configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ScannerSettings {
    pub scan_registry: bool,
    pub scan_filesystem: bool,
    pub scan_startup: bool,
    pub scan_scheduled_tasks: bool,
    pub scan_services: bool,
    /// Also examine temp directories (name matches only).
    pub scan_temp: bool,
    /// Also examine direct children of the user profile (dot-folders).
    pub scan_user_profile: bool,
    /// Also examine Start Menu and Desktop shortcuts.
    pub scan_shortcuts: bool,
    /// Maximum recursion depth below a root (1 = direct children, 4 = deep).
    pub max_depth: u8,
    /// Soft time budget for one scan in seconds.
    pub time_budget_secs: u64,
    /// Maximum number of entries examined per root.
    pub max_entries_per_root: usize,
}

impl Default for ScannerSettings {
    fn default() -> Self {
        ScannerSettings {
            scan_registry: true,
            scan_filesystem: true,
            scan_startup: true,
            scan_scheduled_tasks: true,
            scan_services: true,
            scan_temp: false,
            scan_user_profile: true,
            scan_shortcuts: true,
            max_depth: 2,
            time_budget_secs: 120,
            max_entries_per_root: 25_000,
        }
    }
}

impl ScannerSettings {
    /// Clamp the user-provided values to sane ranges.
    pub fn sanitized(&self) -> ScannerSettings {
        let mut copy = self.clone();
        copy.max_depth = copy.max_depth.clamp(1, 4);
        copy.time_budget_secs = copy.time_budget_secs.clamp(10, 1_800);
        copy.max_entries_per_root = copy.max_entries_per_root.clamp(1_000, 200_000);
        copy
    }
}

/// Cleanup configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CleanupSettings {
    /// Files are moved into quarantine instead of being deleted (strongly recommended).
    pub quarantine_enabled: bool,
    /// Quarantine directory; `None` uses the default below the application data directory.
    pub quarantine_dir: Option<PathBuf>,
    /// Start the cleanup controls in dry-run mode (the mode can still be changed).
    pub dry_run_default: bool,
    /// Confirmation before destructive operations. Always `true`: this safeguard
    /// cannot be switched off through the UI, and the engine enforces it as well.
    pub require_confirmation: bool,
    /// Maximum quarantine size in MB before a warning is shown (0 = unlimited).
    pub quarantine_size_warning_mb: u64,
}

impl Default for CleanupSettings {
    fn default() -> Self {
        CleanupSettings {
            quarantine_enabled: true,
            quarantine_dir: None,
            dry_run_default: false,
            require_confirmation: true,
            quarantine_size_warning_mb: 2_048,
        }
    }
}

/// Advanced options.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AdvancedSettings {
    /// Log level for `tracing`: `error`, `warn`, `info`, `debug`, `trace`.
    pub log_level: String,
    /// Days to keep rotated log files (0 = forever).
    pub log_retention_days: u32,
    /// Timeout for an uninstaller to finish, in seconds.
    pub uninstall_timeout_secs: u64,
}

impl Default for AdvancedSettings {
    fn default() -> Self {
        AdvancedSettings {
            log_level: "info".into(),
            log_retention_days: 14,
            uninstall_timeout_secs: 3_600,
        }
    }
}

impl AdvancedSettings {
    pub fn sanitized(&self) -> AdvancedSettings {
        let mut copy = self.clone();
        if !matches!(
            copy.log_level.as_str(),
            "error" | "warn" | "info" | "debug" | "trace"
        ) {
            copy.log_level = "info".into();
        }
        copy.uninstall_timeout_secs = copy.uninstall_timeout_secs.clamp(60, 14_400);
        copy
    }
}

/// All user settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Settings {
    pub general: GeneralSettings,
    pub scanner: ScannerSettings,
    pub cleanup: CleanupSettings,
    pub advanced: AdvancedSettings,
}

impl Settings {
    /// Merge this (possibly partial) document over the defaults.
    pub fn normalized(&self) -> Settings {
        let mut copy = self.clone();
        copy.scanner = copy.scanner.sanitized();
        copy.advanced = copy.advanced.sanitized();
        // The confirmation safeguard is fixed and can never be disabled.
        copy.cleanup.require_confirmation = true;
        copy
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "{}".to_string())
    }

    pub fn from_json(text: &str) -> Settings {
        serde_json::from_str::<Settings>(text)
            .unwrap_or_default()
            .normalized()
    }

    pub fn dark_theme(&self, system_prefers_dark: bool) -> bool {
        match self.general.theme {
            Theme::Dark => true,
            Theme::Light => false,
            Theme::System => system_prefers_dark,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_documents_load_with_defaults() {
        let settings: Settings = serde_json::from_str(r#"{"scanner":{"max_depth":99,"scan_registry":false},"cleanup":{"require_confirmation":false}}"#).unwrap();
        let settings = settings.normalized();
        assert!(!settings.scanner.scan_registry);
        assert_eq!(settings.scanner.max_depth, 4, "clamped");
        assert!(settings.scanner.scan_filesystem, "default kept");
        assert!(
            settings.cleanup.require_confirmation,
            "safeguard cannot be disabled"
        );
        assert!(settings.cleanup.quarantine_enabled);
        assert_eq!(Settings::default().advanced.log_level, "info");
    }

    #[test]
    fn json_round_trip_and_theme() {
        let mut settings = Settings::default();
        settings.general.theme = Theme::System;
        settings.cleanup.quarantine_dir = Some(PathBuf::from(r"D:\Quarantine"));
        let text = settings.to_json();
        assert_eq!(Settings::from_json(&text), settings.normalized());
        assert!(settings.dark_theme(true));
        settings.general.theme = Theme::Light;
        assert!(!settings.dark_theme(true));
        assert_eq!(Settings::from_json("not json"), Settings::default());
        // Keys of older documents that no longer exist are ignored.
        let legacy: Settings = serde_json::from_str(r#"{"cleanup":{"backup_retention_days":7},"advanced":{"scan_threads":4,"diagnostics_enabled":false}}"#).unwrap();
        assert_eq!(legacy, Settings::default());
        let advanced = AdvancedSettings {
            log_level: "verbose".into(),
            ..AdvancedSettings::default()
        };
        assert_eq!(advanced.sanitized().log_level, "info");
    }
}
