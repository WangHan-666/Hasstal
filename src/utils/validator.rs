//! Strict input validation for every value that reaches the file system or the registry.
//!
//! Validation is deliberately conservative: anything that is not clearly a plain,
//! absolute, traversal-free path (or a well-formed registry path/value name) is rejected.
//! All functions are pure and platform independent so they can be exhaustively tested.
//!
//! Registry mutations follow a slot model: vendor/product keys below `Software` are
//! modifiable, system-owned trees (`Software\Microsoft`, `Policies`, `SAM`, COM classes, ...)
//! are not, except for the few *application-specific slots* inside system trees where
//! applications legitimately register themselves (orphaned `Uninstall` entries,
//! `App Paths`, `Run` values, `MuiCache`/compatibility caches).

use crate::utils::winpath;
use crate::windows::registry::RegRoot;

/// Maximum path length accepted by the validators is defined in [`winpath::MAX_PATH_LENGTH`].
pub const MAX_PATH_LENGTH: usize = winpath::MAX_PATH_LENGTH;

/// Validate a filesystem path string that may later be deleted, moved or created.
///
/// Accepts drive-qualified and UNC paths; rejects relative paths, traversal (`..`),
/// wildcards, alternate data streams, control characters and oversized paths.
pub fn validate_filesystem_path(path: &str) -> Result<(), String> {
    if path.trim().is_empty() {
        return Err("path is empty".to_string());
    }
    if path.len() > winpath::MAX_PATH_LENGTH {
        return Err("path is too long".to_string());
    }
    if !winpath::is_absolute(path) {
        return Err(format!("\"{}\" is not an absolute path", redact(path)));
    }
    let normalized = winpath::normalize(path);
    if winpath::has_traversal(&normalized) {
        return Err("path contains a parent-directory reference (..)".to_string());
    }
    if winpath::has_wildcards(&normalized) {
        return Err("path contains wildcard characters".to_string());
    }
    if winpath::has_invalid_chars(&normalized) {
        return Err("path contains characters that are invalid in Windows paths".to_string());
    }
    if winpath::is_root(&normalized) {
        return Err("a filesystem root cannot be the target of an operation".to_string());
    }
    if path.trim() != path {
        return Err("path has leading or trailing whitespace".to_string());
    }
    // Win32 silently strips trailing dots and spaces from every component and resolves
    // `.` away, so `C:\Windows \System32 .\x` names `C:\Windows\System32\x` although no
    // textual check (protected locations, containment) sees the system path in it.
    for component in normalized.split('/') {
        if component == "." {
            return Err("path contains a reference to the current directory (.)".to_string());
        }
        if component.ends_with('.') || component.ends_with(' ') {
            return Err(
                "a path component ends with a dot or a space, which Windows strips silently"
                    .to_string(),
            );
        }
    }
    Ok(())
}

/// Canonical form used for registry matching: lower-case, forward slashes, with the
/// `SOFTWARE\` root component and the `WOW6432Node\` redirection prefix removed, so both
/// registry views share the same slots (e.g. `microsoft/windows/currentversion/run`).
fn registry_key_form(path: &str) -> String {
    let lowered = winpath::normalize(path.trim_matches('\\')).to_lowercase();
    let lowered = match lowered.strip_prefix("software/wow6432node/") {
        Some(rest) => rest.to_string(),
        None => lowered,
    };
    match lowered.strip_prefix("software/") {
        Some(rest) => rest.to_string(),
        None => lowered,
    }
}

const CV: &str = "microsoft/windows/currentversion";

/// Validate that a whole registry key may be deleted.
pub fn validate_registry_path(root: RegRoot, path: &str) -> Result<(), String> {
    if root == RegRoot::Hkcr {
        return Err(
            "HKCR is a merged, read-only view; target HKCU\\Software\\Classes or HKLM\\Software\\Classes explicitly"
                .to_string(),
        );
    }
    let trimmed = check_key_path(path)?;
    let form = registry_key_form(&trimmed);
    if key_matches_slot(&form) {
        return Ok(());
    }
    if !winpath::normalize(&trimmed).contains('/') {
        return Err("top-level registry keys can never be modified".to_string());
    }
    // Outside the designated slots only vendor and product keys below `Software` are
    // candidates. The scanner enumerates nothing else, and keys elsewhere in the hive
    // (`Control Panel`, `Environment`, `Console`, ...) belong to the system, so they are
    // refused here rather than trusted to a deny list.
    if !is_below_software(&trimmed) {
        return Err(
            "only keys below Software\\ (or designated application slots) can be removed"
                .to_string(),
        );
    }
    match forbidden_registry_prefix(root, &form) {
        Some(prefix) => Err(format!(
            "registry key \"{prefix}\" is a protected system location and cannot be modified"
        )),
        None => Ok(()),
    }
}

/// Whether the key path lies below the `Software` key of its hive (any casing).
fn is_below_software(path: &str) -> bool {
    winpath::normalize(path.trim_matches('\\'))
        .to_lowercase()
        .starts_with("software/")
}

/// Validate the components of a registry key path and return it without surrounding
/// backslashes. Every component must be non-empty, of legal length, free of wildcards
/// and control characters.
fn check_key_path(path: &str) -> Result<String, String> {
    if path.trim().is_empty() {
        return Err("registry key path is empty".to_string());
    }
    let trimmed = path.trim_matches('\\');
    for component in trimmed.split('\\') {
        if component.is_empty() {
            return Err("registry key path contains an empty component".to_string());
        }
        if component.len() > winpath::MAX_KEY_COMPONENT_LENGTH {
            return Err("registry key component is too long".to_string());
        }
        if component.contains(['*', '?']) {
            return Err("registry key path contains wildcard characters".to_string());
        }
        if component.chars().any(char::is_control) {
            return Err("registry key path contains control characters".to_string());
        }
    }
    Ok(trimmed.to_string())
}

/// Key paths below these prefixes are application-specific slots and may be deleted
/// when their ownership has been verified.
const KEY_SLOT_PREFIXES: [&str; 3] = ["app paths/", "uninstall/", "classes/"];

/// `Software\Classes` sub-trees owned by the system; only leaf keys outside these may be deleted.
const RESERVED_CLASS_KEYS: [&str; 14] = [
    "clsid",
    "interface",
    "appx",
    "activatableclasses",
    "local settings",
    "directory",
    "folder",
    "drive",
    "protocol",
    "systemfileassociations",
    "*",
    "exefile",
    "batfile",
    "cmdfile",
];

/// Keys from which individual application values may be removed (canonical form below
/// `Software\Microsoft\Windows\CurrentVersion`). The flat `muicache` form is kept for
/// compatibility; the real key lives under `Explorer`.
const VALUE_SLOT_KEYS: [&str; 13] = [
    "run",
    "runonce",
    "muicache",
    "explorer/muicache",
    "appcompatflags/compatibility assistant/store",
    "compatibility assistant/store",
    "explorer/startupapproved/run",
    "explorer/startupapproved/run32",
    "explorer/startupapproved/startupfolder",
    "startupapproved/run",
    "startupapproved/run32",
    "startupapproved/startupfolder",
    "app paths/",
];

/// Validate that a registry value may be removed from `path` under `root`.
pub fn validate_registry_value_removal(
    root: RegRoot,
    path: &str,
    name: &str,
) -> Result<(), String> {
    if root == RegRoot::Hkcr {
        return Err("HKCR is a merged, read-only view and cannot be modified".to_string());
    }
    validate_registry_value_name(name)?;
    let trimmed = check_key_path(path)?;
    let form = registry_key_form(&trimmed);
    if forbidden_registry_prefix(root, &form).is_some() && !value_key_matches_slot(&form) {
        return Err(format!(
            "values below the protected system location \"{form}\" can only be removed from designated application slots"
        ));
    }
    Ok(())
}

fn key_matches_slot(form: &str) -> bool {
    if let Some(leaf) = form.strip_prefix("classes/") {
        if is_slot_leaf(leaf) && !leaf.starts_with("appx") && !RESERVED_CLASS_KEYS.contains(&leaf) {
            return true;
        }
        // COM class registrations: only a single GUID-named leaf below CLSID is a candidate;
        // its subkeys (InprocServer32, ...) belong to the registration and are never
        // addressed directly. Ownership proof is enforced by the safety policy.
        return leaf
            .strip_prefix("clsid/")
            .is_some_and(|rest| is_slot_leaf(rest) && is_valid_product_code(rest));
    }
    KEY_SLOT_PREFIXES.iter().any(|prefix| {
        form.strip_prefix(&format!("{CV}/{prefix}"))
            .is_some_and(is_slot_leaf)
    })
}

fn value_key_matches_slot(form: &str) -> bool {
    VALUE_SLOT_KEYS.iter().any(|key| {
        let slot = format!("{CV}/{key}");
        form == slot || (key.ends_with('/') && form.strip_prefix(&slot).is_some_and(is_slot_leaf))
    })
}

/// A slot leaf is a single, non-empty component (optionally suffixed with `.exe`).
fn is_slot_leaf(leaf: &str) -> bool {
    !leaf.is_empty() && !leaf.contains('/') && leaf != "." && leaf != ".."
}

/// Registry prefixes that are never valid cleanup targets for the given root.
fn forbidden_registry_prefix(root: RegRoot, key: &str) -> Option<&'static str> {
    const SHARED: &[&str] = &[
        "microsoft",
        "windows",
        "policies",
        "classes",
        "registeredapplications",
        "wow6432node",
        "volatile environment",
        "internet settings",
    ];
    const MACHINE_ONLY: &[&str] = &["system", "sam", "security", "hardware"];
    let all: Vec<&'static str> = SHARED
        .iter()
        .chain(MACHINE_ONLY.iter().filter(|_| root == RegRoot::Hklm))
        .copied()
        .collect();
    all.iter()
        .find(|prefix| key == **prefix || key.starts_with(&format!("{prefix}/")))
        .copied()
}

/// Validate a registry value name (`""` denotes the default value).
pub fn validate_registry_value_name(name: &str) -> Result<(), String> {
    if name.len() > 16_383 {
        return Err("registry value name is too long".to_string());
    }
    if name.contains(['*', '?']) {
        return Err("registry value name contains wildcard characters".to_string());
    }
    if name.chars().any(char::is_control) {
        return Err("registry value name contains control characters".to_string());
    }
    Ok(())
}

/// Whether `code` is a valid MSI product code (`{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}`).
pub fn is_valid_product_code(code: &str) -> bool {
    let bytes = code.as_bytes();
    if bytes.len() != 38 || bytes[0] != b'{' || bytes[37] != b'}' {
        return false;
    }
    const DASHES: [usize; 4] = [9, 14, 19, 24];
    for (index, &byte) in bytes.iter().enumerate() {
        if index == 0 || index == 37 {
            continue;
        }
        if DASHES.contains(&index) {
            if byte != b'-' {
                return false;
            }
        } else if !byte.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

/// Whether `name` is a well-formed MSIX package full name
/// (`Name_Version_Arch__ResourceId_PublisherId`,
/// e.g. `Microsoft.WindowsCalculator_11.0.1.0_neutral_~_8wekyb3d8bbwe`).
pub fn is_valid_package_full_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 255 {
        return false;
    }
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '~');
    if !name.chars().all(plain) {
        return false;
    }
    let parts: Vec<&str> = name.split('_').collect();
    if parts.len() != 5 {
        return false;
    }
    match parts.as_slice() {
        [product, version, arch, resource, publisher] => {
            !product.is_empty()
                && version.split('.').count() == 4
                && !arch.is_empty()
                && !publisher.is_empty()
                && (resource.is_empty() || *resource == "~")
        }
        _ => false,
    }
}

/// Mask the user name inside a profile path for logs, using the real profile directory.
///
/// `C:\Users\alice\x` with profile `C:\Users\alice` becomes `<user-profile>\x`.
pub fn redact_with(path: &str, profile_dir: &str) -> String {
    let normalized = winpath::normalize(path);
    let profile = winpath::key(profile_dir);
    if profile.len() > 3 {
        if let Some(rest) = winpath::relative_to(&normalized, &profile) {
            if rest.is_empty() {
                return "<user-profile>".to_string();
            }
            return format!("<user-profile>/{rest}");
        }
    }
    redact(&normalized)
}

/// Mask the user name inside a `C:\Users\<name>\...` path (`C:\Users\alice\x` -> `C:/Users/<user>/x`).
pub fn redact(path: &str) -> String {
    let normalized = winpath::normalize(path);
    let lower = normalized.to_lowercase();
    if let Some(rest) = lower.strip_prefix("c:/users/") {
        return match rest.find('/') {
            Some(slash) => match normalized.get("C:/Users/".len() + slash + 1..) {
                Some(tail) => format!("C:/Users/<user>/{tail}"),
                None => "C:/Users/<user>".to_string(),
            },
            None => "C:/Users/<user>".to_string(),
        };
    }
    normalized
}

#[cfg(test)]
mod tests {
    use super::*;
    use RegRoot::*;

    #[test]
    fn filesystem_paths() {
        assert!(validate_filesystem_path(r"C:\Program Files\App").is_ok());
        assert!(validate_filesystem_path(r"\\server\share\app").is_ok());
        assert!(validate_filesystem_path(r"\\?\C:\Program Files\App").is_ok());
        assert!(validate_filesystem_path("").is_err());
        assert!(validate_filesystem_path("relative\\path").is_err());
        assert!(validate_filesystem_path(r"C:\App\..\Windows").is_err());
        assert!(validate_filesystem_path(r"C:\App\*").is_err());
        assert!(validate_filesystem_path("file.txt:stream").is_err());
        assert!(validate_filesystem_path(r"C:\App\x?y").is_err());
        assert!(validate_filesystem_path("C:\\").is_err(), "root refused");
        assert!(validate_filesystem_path(r"C:\App ").is_err());
        assert!(
            validate_filesystem_path(r"C:\Windows.\Temp").is_err(),
            "a trailing dot is stripped by Windows and hides the system path"
        );
        assert!(validate_filesystem_path(r"C:\Windows \Temp").is_err());
        assert!(validate_filesystem_path(r"C:\App\.\x").is_err());
        assert!(
            validate_filesystem_path(r"C:\App.v2\x.bin").is_ok(),
            "dots inside a name are ordinary"
        );
    }

    #[test]
    fn registry_key_slots() {
        assert!(validate_registry_path(Hkcu, r"Software\Zoom").is_ok());
        assert!(validate_registry_path(Hklm, r"SOFTWARE\Vendor\Product").is_ok());
        assert!(
            validate_registry_path(Hkcu, r"Software\Classes\zoom.exe").is_ok(),
            "app-specific class key allowed"
        );
        assert!(
            validate_registry_path(Hkcu, r"Software\Classes\ZoomProgId\shell").is_err(),
            "only leaves of Classes"
        );
        assert!(
            validate_registry_path(Hklm, r"SOFTWARE\Classes\AppXManifest").is_err(),
            "reserved class subtree"
        );
        assert!(validate_registry_path(
            Hkcu,
            r"Microsoft\Windows\CurrentVersion\App Paths\app.exe"
        )
        .is_ok());
        assert!(validate_registry_path(
            Hkcu,
            r"Microsoft\Windows\CurrentVersion\App Paths\app.exe\shell"
        )
        .is_err());
        assert!(
            validate_registry_path(Hkcu, r"Microsoft\Windows\CurrentVersion\App Paths").is_err()
        );
        assert!(validate_registry_path(Hklm, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{01234567-89AB-CDEF-0123-456789ABCDEF}").is_ok());
        assert!(validate_registry_path(
            Hklm,
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\App"
        )
        .is_ok());
        assert!(validate_registry_path(
            Hklm,
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
        )
        .is_err());
        assert!(validate_registry_path(Hkcu, "").is_err());
        assert!(
            validate_registry_path(Hkcu, r"Software").is_err(),
            "top-level key refused"
        );
        assert!(validate_registry_path(Hkcu, r"Software\Zoom\\x").is_err());
        assert!(validate_registry_path(Hkcu, r"Software\Zo*om").is_err());
        assert!(validate_registry_path(Hkcu, r"Microsoft\Windows\CurrentVersion\Run").is_err());
        assert!(validate_registry_path(
            Hklm,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
        )
        .is_err());
        assert!(
            validate_registry_path(
                Hklm,
                r"SOFTWARE\Classes\CLSID\{01234567-89AB-CDEF-0123-456789ABCDEF}"
            )
            .is_ok(),
            "GUID leaf COM class is a candidate"
        );
        assert!(
            validate_registry_path(
                Hklm,
                r"SOFTWARE\Classes\CLSID\{01234567-89AB-CDEF-0123-456789ABCDEF}\InprocServer32"
            )
            .is_err(),
            "subkeys of a class are never addressed"
        );
        assert!(
            validate_registry_path(Hklm, r"SOFTWARE\Classes\CLSID\Zoom").is_err(),
            "only GUID leaves"
        );
        assert!(
            validate_registry_path(
                Hklm,
                r"SOFTWARE\Classes\Interface\{01234567-89AB-CDEF-0123-456789ABCDEF}"
            )
            .is_err(),
            "COM interfaces are shared"
        );
        assert!(validate_registry_path(Hklm, r"SAM\SAM").is_err());
        assert!(
            validate_registry_path(Hkcr, r"Anything\Here").is_err(),
            "HKCR is read-only"
        );
        assert!(
            validate_registry_path(Hkcu, r"Control Panel\Colors").is_err(),
            "keys outside Software belong to the system, whatever their name"
        );
        assert!(validate_registry_path(Hkcu, r"Environment\Zoom").is_err());
        assert!(validate_registry_path(Hkcu, r"software\Zoom").is_ok());
    }

    #[test]
    fn registry_value_slots() {
        let run = r"Software\Microsoft\Windows\CurrentVersion\Run";
        assert!(validate_registry_value_removal(Hkcu, run, "Zoom").is_ok());
        assert!(validate_registry_value_removal(
            Hklm,
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
            "App"
        )
        .is_ok());
        assert!(validate_registry_value_removal(
            Hkcu,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\MuiCache",
            "C:\\x\\y.exe.FriendlyAppName"
        )
        .is_ok());
        assert!(validate_registry_value_removal(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store", "C:\\x\\y.exe").is_ok());
        assert!(validate_registry_value_removal(
            Hkcu,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
            "Zoom"
        )
        .is_ok());
        assert!(validate_registry_value_removal(Hkcu, r"Software\Microsoft\Windows\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store\Extra", "x").is_err(), "only the exact store key is a slot");
        assert!(validate_registry_value_removal(
            Hkcu,
            r"Software\Microsoft\Windows\CurrentVersion\App Paths\app.exe",
            "Path"
        )
        .is_ok());
        assert!(validate_registry_value_removal(
            Hkcu,
            r"Software\Microsoft\Windows\CurrentVersion\App Paths",
            "x"
        )
        .is_err());
        assert!(validate_registry_value_removal(
            Hkcu,
            r"Software\Microsoft\Windows\CurrentVersion\Policies\System",
            "x"
        )
        .is_err());
        assert!(validate_registry_value_removal(Hkcu, run, "a*b").is_err());
        assert!(validate_registry_value_removal(Hkcr, run, "Zoom").is_err());
        assert!(validate_registry_value_removal(Hkcu, r"Software\Zoom", "x").is_ok());
    }

    #[test]
    fn identifiers_and_redaction() {
        assert!(is_valid_product_code(
            "{01234567-89AB-CDEF-0123-456789ABCDEF}"
        ));
        assert!(!is_valid_product_code(
            "{01234567-89AB-CDEF-0123-456789ABCDE}"
        ));
        assert!(!is_valid_product_code(
            "01234567-89AB-CDEF-0123-456789ABCDEF"
        ));
        assert!(!is_valid_product_code(
            "{01234567-89AB-CDEF-0123-456789ABCDEG}"
        ));
        assert!(!is_valid_product_code(
            "{01234567_89AB-CDEF-0123-456789ABCDEF}"
        ));
        assert!(is_valid_product_code(
            "{01234567-89ab-cdef-0123-456789abcdef}"
        ));
        assert!(is_valid_package_full_name(
            "Microsoft.WindowsCalculator_11.2309.2.0_neutral_~_8wekyb3d8bbwe"
        ));
        assert!(is_valid_package_full_name(
            "OpenJS.NodeJSLTS_20.11.0.0_x64__8wekyb3d8bbwe"
        ));
        assert!(!is_valid_package_full_name(
            "Microsoft.WindowsCalculator_11_neutral_~_8wekyb3d8bbwe"
        ));
        assert!(!is_valid_package_full_name(
            "Microsoft.WindowsCalculator;calc"
        ));
        assert!(!is_valid_package_full_name(""));
        assert_eq!(
            redact(r"C:\Users\alice\AppData\Local\x"),
            "C:/Users/<user>/AppData/Local/x"
        );
        assert_eq!(redact(r"c:\users\alice"), "C:/Users/<user>");
        assert_eq!(redact(r"C:\Program Files\App"), "C:/Program Files/App");
        assert_eq!(
            redact_with(r"D:\Users\Bob\x\y", r"D:\Users\Bob"),
            "<user-profile>/x/y"
        );
        assert_eq!(
            redact_with(r"D:\Users\Bob", r"D:\Users\Bob"),
            "<user-profile>"
        );
        assert_eq!(redact_with(r"C:\Windows", r"D:\Users\Bob"), "C:/Windows");
    }
}
