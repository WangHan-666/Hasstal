//! Build script: embeds the application icon, the Windows manifest and version
//! information into the executable.
//!
//! The resource is compiled only for Windows targets and only when a resource
//! compiler (`rc.exe` from the Windows SDK, `llvm-rc`, or `windres`) is available.
//! When none is found the build continues without the embedded resource and a
//! warning is printed, so cross-compilation and `cargo check` never fail here.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=assets/windows/app.rc.in");
    println!("cargo:rerun-if-changed=assets/windows/app.manifest");
    println!("cargo:rerun-if-changed=assets/icons/deep-uninstaller.ico");

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap_or_default());
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        return;
    }
    let target = env::var("TARGET").unwrap_or_default();
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap_or_default());
    let res_path = out_dir.join("deep-uninstaller.res");

    let Some(rc_path) = render_resource_script(&manifest_dir, &out_dir) else {
        return;
    };

    match compile_resource(&target, &rc_path, &res_path) {
        Ok(()) => {
            println!("cargo:rustc-link-arg-bins={}", res_path.display());
        }
        Err(error) => {
            // Missing resource compiler is not fatal: the binary still works,
            // it just ships without the embedded icon/manifest.
            println!("cargo:warning=resource script not compiled ({error}); application icon and manifest are not embedded");
        }
    }
}

/// Numeric version for `FILEVERSION`/`PRODUCTVERSION`: pre-release and build
/// metadata are dropped because Windows only accepts four 16-bit numbers.
fn numeric_version() -> String {
    let raw = env::var("CARGO_PKG_VERSION").unwrap_or_default();
    let core = raw.split(['-', '+']).next().unwrap_or("0.0.0");
    let mut parts: [u32; 4] = [0; 4];
    for (slot, part) in parts.iter_mut().zip(core.split('.').take(4)) {
        *slot = part.trim_start_matches('0').parse::<u32>().unwrap_or(0) & 0xFFFF;
    }
    parts
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

fn render_resource_script(manifest_dir: &Path, out_dir: &Path) -> Option<PathBuf> {
    let template = match fs::read_to_string(manifest_dir.join("assets/windows/app.rc.in")) {
        Ok(text) => text,
        Err(error) => {
            println!("cargo:warning=cannot read assets/windows/app.rc.in: {error}");
            return None;
        }
    };
    let rc_text = template
        .replace("@@VERSION_NUMERIC@@", &numeric_version())
        .replace(
            "@@VERSION_STRING@@",
            &env::var("CARGO_PKG_VERSION").unwrap_or_default(),
        )
        .replace(
            "@@ICON_PATH@@",
            &manifest_dir
                .join("assets/icons/deep-uninstaller.ico")
                .to_string_lossy()
                .replace('\\', "/"),
        )
        .replace(
            "@@MANIFEST_PATH@@",
            &manifest_dir
                .join("assets/windows/app.manifest")
                .to_string_lossy()
                .replace('\\', "/"),
        );
    let rc_path = out_dir.join("app.rc");
    if let Err(error) = fs::write(&rc_path, rc_text) {
        println!("cargo:warning=cannot write resource script: {error}");
        return None;
    }
    Some(rc_path)
}

fn compile_resource(target: &str, rc_path: &Path, res_path: &Path) -> Result<(), String> {
    // 1. The Windows SDK resource compiler discovered through the registry (cc crate).
    if let Some(tool) = cc::windows_registry::find_tool(target, "rc.exe") {
        let mut command = tool.to_command();
        command
            .arg("/nologo")
            .arg("/c")
            .arg("65001")
            .arg("/fo")
            .arg(res_path)
            .arg(rc_path);
        return run(command, "rc.exe");
    }
    // 2. LLVM's drop-in replacement (common on GitHub runners and cross setups).
    if let Ok(path) = which("llvm-rc.exe").or_else(|_| which("llvm-rc")) {
        let mut command = Command::new(path);
        command
            .arg("/nologo")
            .arg("/c")
            .arg("65001")
            .arg("/fo")
            .arg(res_path)
            .arg(rc_path);
        return run(command, "llvm-rc");
    }
    // 3. GNU windres (MinGW toolchains).
    if let Ok(path) = which("windres") {
        let mut command = Command::new(path);
        command
            .arg("-O")
            .arg("res")
            .arg("-i")
            .arg(rc_path)
            .arg("-o")
            .arg(res_path);
        return run(command, "windres");
    }
    Err("no resource compiler found (rc.exe / llvm-rc / windres)".to_string())
}

fn which(tool: &str) -> Result<PathBuf, ()> {
    let paths = env::var_os("PATH").ok_or(())?;
    for directory in env::split_paths(&paths) {
        let candidate = directory.join(tool);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    Err(())
}

fn run(mut command: Command, name: &str) -> Result<(), String> {
    let output = command
        .output()
        .map_err(|error| format!("{name} failed to start: {error}"))?;
    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        Err(format!(
            "{name} exited with {}: {stderr} {stdout}",
            output.status
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::numeric_version;

    #[test]
    fn numeric_version_drops_labels_and_clamps() {
        std::env::set_var("CARGO_PKG_VERSION", "1.2.3-beta.1+build.9");
        assert_eq!(numeric_version(), "1,2,3,0");
        std::env::set_var("CARGO_PKG_VERSION", "2.0");
        assert_eq!(numeric_version(), "2,0,0,0");
        std::env::set_var("CARGO_PKG_VERSION", "0.10.70001");
        assert_eq!(numeric_version(), "0,10,4465,0");
    }
}
