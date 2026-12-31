//! Deep Uninstaller - a safety-first deep uninstaller for Windows.
//!
//! Crate layout:
//! * [`models`] - data shared between layers,
//! * [`windows`] - Windows integration (traits, Win32 implementations, in-memory mocks),
//! * [`core`] - platform-independent engine (detection, matching, scanning, safety,
//!   cleanup, quarantine, registry backup, uninstall, bulk operations),
//! * [`database`] - SQLite persistence,
//! * [`services`] - orchestration used by the UI,
//! * [`utils`] - errors, validation, logging, formatting.

pub mod core;
pub mod database;
pub mod models;
pub mod services;
pub mod ui;
pub mod utils;
pub mod windows;

/// Fixtures shared by the unit tests (not compiled outside test builds).
#[cfg(test)]
mod test_support;

/// Application name used in titles, logs and history.
pub const APP_NAME: &str = "Deep Uninstaller";
/// Crate version (from `Cargo.toml`).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// Source repository (shown in the About page).
pub const REPOSITORY: &str = "https://github.com/your-github-user/deep-uninstaller";

/// Launch the desktop application (Windows only).
#[cfg(windows)]
pub fn run() -> anyhow::Result<()> {
    ui::run()
}

/// Show an error the application cannot recover from (Windows only).
#[cfg(windows)]
pub fn show_fatal_error(message: &str) {
    use ::windows::core::HSTRING;
    use ::windows::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};
    unsafe {
        MessageBoxW(
            None,
            &HSTRING::from(message),
            &HSTRING::from(APP_NAME),
            MB_OK | MB_ICONERROR,
        );
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_is_semver() {
        let parts: Vec<u32> = super::VERSION
            .split('.')
            .map(|p| p.parse().expect("numeric version"))
            .collect();
        assert_eq!(parts.len(), 3);
    }
}
