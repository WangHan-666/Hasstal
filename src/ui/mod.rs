//! User interface: egui/eframe application (runs on Windows; it compiles on every
//! target so that it can be type-checked, linted and unit-tested during development).
#![allow(clippy::too_many_arguments)]

pub mod app;
pub mod components;
pub mod i18n;
pub mod pages;
pub mod theme;

pub use i18n::tr;

/// Start the desktop application.
#[cfg(windows)]
pub fn run() -> anyhow::Result<()> {
    app::run()
}

/// Non-Windows builds have no runnable interface (the application targets Windows).
#[cfg(not(windows))]
pub fn run() -> anyhow::Result<()> {
    anyhow::bail!("the graphical interface is only available on Windows")
}
