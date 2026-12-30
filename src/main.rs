//! Executable entry point.

#[cfg(windows)]
fn main() -> anyhow::Result<()> {
    deep_uninstaller::run()
}

#[cfg(not(windows))]
fn main() {
    eprintln!("Deep Uninstaller is a Windows application (Windows 10/11, x64).");
    eprintln!("This build was produced on a non-Windows host for testing purposes and has no user interface.");
    std::process::exit(2);
}
