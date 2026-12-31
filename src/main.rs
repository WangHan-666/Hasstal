//! Executable entry point.

// GUI program: Windows must not open a console (CMD) window next to the application.
#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
fn main() {
    // There is no console, so a startup error has to be shown in a message box.
    if let Err(error) = deep_uninstaller::run() {
        deep_uninstaller::show_fatal_error(&format!("{error:#}"));
        std::process::exit(1);
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("Deep Uninstaller is a Windows application (Windows 10/11, x64).");
    eprintln!("This build was produced on a non-Windows host for testing purposes and has no user interface.");
    std::process::exit(2);
}
