//! Registry backup, restore, `.reg` export and orphaned-entry detection.
//!
//! Every registry modification made by this application is preceded by a recursive backup
//! that preserves value types. Backups are stored as JSON (machine readable, used for
//! restore) and as a `.reg` file (UTF-16LE, importable by `regedit`).
//!
//! Restores are *not* transactional: if a restore fails half-way, the keys written so far
//! remain on the system and the error reports what happened.

use std::io::Write;
use std::path::Path;

use crate::models::quarantine::RegistryBackup;
use crate::utils::format::now_iso;
use crate::utils::winpath;
use crate::utils::{Error, Result};
use crate::windows::registry::{
    RegAccess, RegRoot, RegValue, RegValueData, RegView, Registry, RegistryKey, UNINSTALL_PATH,
};

/// Safety limits for recursive backups.
const MAX_BACKUP_KEYS: usize = 5_000;

/// Recursively back up a registry key (all values and sub keys, types preserved).
pub fn backup_key(
    registry: &dyn Registry,
    root: RegRoot,
    view: RegView,
    key_path: &str,
) -> Result<RegistryBackup> {
    let mut budget = MAX_BACKUP_KEYS;
    let key = registry.open_key(root, key_path, view, RegAccess::Read)?;
    backup_opened(registry, root, view, key_path, key.as_ref(), &mut budget)
}

fn backup_opened(
    registry: &dyn Registry,
    root: RegRoot,
    view: RegView,
    key_path: &str,
    key: &dyn RegistryKey,
    budget: &mut usize,
) -> Result<RegistryBackup> {
    if *budget == 0 {
        return Err(Error::Validation(format!(
            "registry backup of {} exceeded {MAX_BACKUP_KEYS} keys",
            root.full_path(key_path)
        )));
    }
    *budget -= 1;
    let values = key.values()?;
    let mut subkeys = Vec::new();
    for name in key.subkeys()? {
        let sub_path = format!(r"{key_path}\{name}");
        if let Some(sub_key) = registry.open_key_optional(root, &sub_path, view)? {
            subkeys.push(backup_opened(
                registry,
                root,
                view,
                &sub_path,
                sub_key.as_ref(),
                budget,
            )?);
        }
    }
    Ok(RegistryBackup {
        root,
        view,
        key_path: key_path.to_string(),
        values,
        subkeys,
        captured_at: now_iso(),
    })
}

/// Back up a single value (as a one-value leaf).
pub fn backup_value(
    registry: &dyn Registry,
    root: RegRoot,
    view: RegView,
    key_path: &str,
    name: &str,
) -> Result<RegistryBackup> {
    let key = registry.open_key(root, key_path, view, RegAccess::Read)?;
    let value = key.value(name)?.ok_or_else(|| {
        Error::registry(
            root.display(),
            key_path,
            format!("value \"{name}\" does not exist"),
        )
    })?;
    Ok(RegistryBackup {
        root,
        view,
        key_path: key_path.to_string(),
        values: vec![RegValue::new(name, value)],
        subkeys: Vec::new(),
        captured_at: now_iso(),
    })
}

/// Restore a backup: recreate keys and values. Returns the number of values written.
/// Existing values with the same name are overwritten; other values are left untouched.
pub fn restore_backup(registry: &dyn Registry, backup: &RegistryBackup) -> Result<usize> {
    let mut written = 0;
    restore_node(registry, backup, &mut written)?;
    Ok(written)
}

fn restore_node(
    registry: &dyn Registry,
    backup: &RegistryBackup,
    written: &mut usize,
) -> Result<()> {
    let key = registry.create_key(backup.root, &backup.key_path, backup.view)?;
    for value in &backup.values {
        if matches!(value.data, RegValueData::None) {
            continue;
        }
        key.set_value(Some(value.name.as_str()), &value.data)?;
        *written += 1;
    }
    for subkey in &backup.subkeys {
        restore_node(registry, subkey, written)?;
    }
    Ok(())
}

/// `.reg` file content (text) for a backup, in `regedit` version 5 format.
pub fn export_reg(backup: &RegistryBackup) -> String {
    let mut out = String::from("Windows Registry Editor Version 5.00\r\n\r\n");
    write_reg_node(&mut out, backup);
    out
}

fn reg_key_display(root: RegRoot, view: RegView, key_path: &str) -> String {
    if view == RegView::System32
        && root == RegRoot::Hklm
        && !key_path.to_lowercase().starts_with("software\\wow6432node")
    {
        return format!(
            r"HKLM\Software\Wow6432Node\{}",
            key_path.strip_prefix("SOFTWARE\\").unwrap_or(key_path)
        );
    }
    root.full_path(key_path)
}

fn write_reg_node(out: &mut String, backup: &RegistryBackup) {
    out.push_str(&format!(
        "[{}]\r\n",
        reg_key_display(backup.root, backup.view, &backup.key_path)
    ));
    let mut sorted: Vec<&RegValue> = backup.values.iter().collect();
    sorted.sort_by(|a, b| a.name.cmp(&b.name));
    for value in sorted {
        out.push_str(&format!("{}\r\n", reg_line(&value.name, &value.data)));
    }
    out.push_str("\r\n");
    for subkey in &backup.subkeys {
        write_reg_node(out, subkey);
    }
}

fn reg_line(name: &str, data: &RegValueData) -> String {
    let quoted_name = if name.is_empty() {
        "@".to_string()
    } else {
        format!("\"{}\"", name.replace('\\', "\\\\").replace('"', "\\\""))
    };
    match data {
        RegValueData::None => format!("{quoted_name}=-"),
        RegValueData::String(text) => format!("{quoted_name}=\"{}\"", reg_escape(text)),
        RegValueData::ExpandString(text) => format!("{quoted_name}=hex(2):{}", hex_utf16(text)),
        RegValueData::Link(text) => format!("{quoted_name}=hex(6):{}", hex_utf16(text)),
        RegValueData::Binary(bytes) => format!("{quoted_name}=hex:{}", hex_bytes(bytes)),
        RegValueData::Dword(value) | RegValueData::DwordBigEndian(value) => {
            format!("{quoted_name}=dword:{value:08x}")
        }
        RegValueData::MultiString(items) => {
            let mut units: Vec<u16> = Vec::new();
            for item in items {
                units.extend(item.encode_utf16());
                units.push(0);
            }
            units.extend([0, 0]);
            format!("{quoted_name}=hex(7):{}", hex_u16(&units))
        }
        RegValueData::Qword(value) => format!(
            "{quoted_name}=hex(b):{:02x},{:02x},{:02x},{:02x},{:02x},{:02x},{:02x},{:02x}",
            (value & 0xff) as u8,
            ((value >> 8) & 0xff) as u8,
            ((value >> 16) & 0xff) as u8,
            ((value >> 24) & 0xff) as u8,
            ((value >> 32) & 0xff) as u8,
            ((value >> 40) & 0xff) as u8,
            ((value >> 48) & 0xff) as u8,
            ((value >> 56) & 0xff) as u8
        ),
    }
}

fn reg_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c == '\u{7f}' => {
                out.push_str(&format!("\\x{:02x}", c as u32))
            }
            c => out.push(c),
        }
    }
    out
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(",")
}

fn hex_u16(units: &[u16]) -> String {
    let bytes: Vec<u8> = units.iter().flat_map(|u| u.to_le_bytes()).collect();
    hex_bytes(&bytes)
}

fn hex_utf16(text: &str) -> String {
    let units: Vec<u16> = text.encode_utf16().chain([0, 0]).collect();
    hex_u16(&units)
}

/// Write a `.reg` file the way `regedit` expects it: UTF-16 little endian with BOM.
pub fn write_reg_file(path: &Path, text: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut file = std::fs::File::create(path)?;
    file.write_all(&[0xFF, 0xFE])?;
    for unit in text.encode_utf16() {
        file.write_all(&unit.to_le_bytes())?;
    }
    Ok(())
}

/// An uninstall registration whose target no longer exists.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct OrphanEntry {
    pub root: RegRoot,
    pub view: RegView,
    pub key_path: String,
    pub display_name: String,
    pub publisher: Option<String>,
    pub install_location: Option<String>,
    pub uninstall_string: Option<String>,
    pub is_msi: bool,
    pub reason: String,
}

impl OrphanEntry {
    pub fn display_path(&self) -> String {
        if self.view == RegView::System32 && self.root == RegRoot::Hklm {
            format!(
                r"HKLM\Software\Wow6432Node\{}",
                self.key_path
                    .strip_prefix("SOFTWARE\\")
                    .unwrap_or(&self.key_path)
            )
        } else {
            self.root.full_path(&self.key_path)
        }
    }
}

/// List `Uninstall` entries whose uninstaller and installation directory are gone.
///
/// MSI products are never reported as orphans (their uninstaller is `msiexec`, which
/// always exists); entries without any path information are not reported either, because
/// their state cannot be established.
pub fn find_orphan_uninstall_entries(
    registry: &dyn Registry,
    file_exists: &dyn Fn(&str) -> bool,
) -> Vec<OrphanEntry> {
    let mut orphans = Vec::new();
    for root in [RegRoot::Hklm, RegRoot::Hkcu] {
        for view in [RegView::System64, RegView::System32] {
            let Some(key) = registry
                .open_key_optional(root, UNINSTALL_PATH, view)
                .ok()
                .flatten()
            else {
                continue;
            };
            for leaf in key.subkeys().unwrap_or_default() {
                let key_path = format!(r"{UNINSTALL_PATH}\{leaf}");
                let Ok(Some(entry)) = registry.open_key_optional(root, &key_path, view) else {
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
                let dword = |name: &str| {
                    values
                        .iter()
                        .find(|v| v.name.eq_ignore_ascii_case(name))
                        .and_then(|v| v.data.as_u64())
                };
                let is_msi = dword("WindowsInstaller").is_some_and(|v| v != 0);
                let system_component = dword("SystemComponent").is_some_and(|v| v != 0);
                if is_msi || system_component || dword("NoRemove").is_some_and(|v| v != 0) {
                    continue;
                }
                let uninstall_string =
                    text("UninstallString").or_else(|| text("QuietUninstallString"));
                let install_location = text("InstallLocation");
                let (program, _) = uninstall_string
                    .as_deref()
                    .map(|command| {
                        crate::core::uninstall::split_command_line_with(command, file_exists)
                    })
                    .unwrap_or_default();
                let program_missing = program
                    .as_deref()
                    .is_some_and(|p| winpath::is_absolute(p) && !file_exists(p));
                let location_missing = install_location
                    .as_deref()
                    .is_some_and(|l| !file_exists(&crate::utils::expand_env(l).0));
                let reason = match (&uninstall_string, &install_location) {
                    (Some(_), Some(_)) if program_missing && location_missing => {
                        "Uninstaller and installation directory no longer exist".to_string()
                    }
                    (Some(_), None) if program_missing => {
                        "Uninstaller no longer exists and no installation directory is recorded"
                            .to_string()
                    }
                    (None, Some(_)) if location_missing => {
                        "Installation directory no longer exists and no uninstaller is registered"
                            .to_string()
                    }
                    _ => continue,
                };
                orphans.push(OrphanEntry {
                    root,
                    view,
                    key_path,
                    display_name: text("DisplayName").unwrap_or_else(|| leaf.clone()),
                    publisher: text("Publisher"),
                    install_location,
                    uninstall_string,
                    is_msi,
                    reason,
                });
            }
        }
    }
    orphans
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::windows::mock::MemoryRegistry;
    use crate::windows::registry::RegValueData as V;

    fn seeded() -> MemoryRegistry {
        let reg = MemoryRegistry::new();
        reg.seed(
            RegRoot::Hkcu,
            RegView::System64,
            r"SOFTWARE\Zoom",
            vec![
                ("DisplayName", V::String("Zoom \"video\"".into())),
                ("Count", V::Dword(7)),
                ("Big", V::Qword(0x0102030405060708)),
                ("Path", V::ExpandString(r"%TEMP%\zoom".into())),
                ("Multi", V::MultiString(vec!["a".into(), "b".into()])),
                ("Bin", V::Binary(vec![0xDE, 0xAD])),
                ("", V::String("default".into())),
            ],
        );
        reg.seed(
            RegRoot::Hkcu,
            RegView::System64,
            r"SOFTWARE\Zoom\Settings",
            vec![("Verbose", V::Dword(1)), ("None", V::None)],
        );
        reg
    }

    #[test]
    fn backup_round_trip_restores_types_and_values() {
        let reg = seeded();
        let backup = backup_key(&reg, RegRoot::Hkcu, RegView::System64, r"SOFTWARE\Zoom").unwrap();
        assert_eq!(backup.key_count(), 2);
        assert_eq!(backup.value_count(), 9);
        assert_eq!(backup.subkeys[0].key_path, r"SOFTWARE\Zoom\Settings");
        assert!(reg
            .delete_key(RegRoot::Hkcu, r"SOFTWARE\Zoom", RegView::System64)
            .is_ok());
        assert!(!reg.contains(RegRoot::Hkcu, RegView::System64, r"SOFTWARE\Zoom"));
        let written = restore_backup(&reg, &backup).unwrap();
        assert_eq!(written, 8, "REG_NONE values are not restored");
        assert_eq!(
            reg.get(
                RegRoot::Hkcu,
                RegView::System64,
                r"SOFTWARE\Zoom",
                "DisplayName"
            ),
            Some(V::String("Zoom \"video\"".into()))
        );
        assert_eq!(
            reg.get(RegRoot::Hkcu, RegView::System64, r"SOFTWARE\Zoom", "Count"),
            Some(V::Dword(7))
        );
        assert_eq!(
            reg.get(RegRoot::Hkcu, RegView::System64, r"SOFTWARE\Zoom", "Big"),
            Some(V::Qword(0x0102030405060708))
        );
        assert_eq!(
            reg.get(RegRoot::Hkcu, RegView::System64, r"SOFTWARE\Zoom", "Multi"),
            Some(V::MultiString(vec!["a".into(), "b".into()]))
        );
        assert_eq!(
            reg.get(RegRoot::Hkcu, RegView::System64, r"SOFTWARE\Zoom", ""),
            Some(V::String("default".into()))
        );
        assert_eq!(
            reg.get(
                RegRoot::Hkcu,
                RegView::System64,
                r"SOFTWARE\Zoom\Settings",
                "Verbose"
            ),
            Some(V::Dword(1))
        );
        let value_backup = backup_value(
            &reg,
            RegRoot::Hkcu,
            RegView::System64,
            r"SOFTWARE\Zoom",
            "Count",
        )
        .unwrap();
        assert_eq!(value_backup.values.len(), 1);
        assert!(backup_value(
            &reg,
            RegRoot::Hkcu,
            RegView::System64,
            r"SOFTWARE\Zoom",
            "Missing"
        )
        .is_err());
        assert!(backup_key(&reg, RegRoot::Hkcu, RegView::System64, r"SOFTWARE\Missing").is_err());
    }

    #[test]
    fn reg_export_format() {
        let reg = seeded();
        let backup = backup_key(&reg, RegRoot::Hkcu, RegView::System64, r"SOFTWARE\Zoom").unwrap();
        let text = export_reg(&backup);
        assert!(text
            .starts_with("Windows Registry Editor Version 5.00\r\n\r\n[HKCU\\SOFTWARE\\Zoom]\r\n"));
        assert!(text.contains("\"Count\"=dword:00000007"));
        assert!(text.contains("@=\"default\""));
        assert!(
            text.contains("\"DisplayName\"=\"Zoom \\\"video\\\"\""),
            "{text}"
        );
        assert!(text.contains("\"Big\"=hex(b):08,07,06,05,04,03,02,01"));
        assert!(text.contains("\"Bin\"=hex:de,ad"));
        assert!(text.contains("\"None\"=-"));
        assert!(text.contains("[HKCU\\SOFTWARE\\Zoom\\Settings]"));
        assert!(text.contains("\"Multi\"=hex(7):61,00,00,00,62,00,00,00,00,00,00,00"));
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("zoom.reg");
        write_reg_file(&path, &text).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(&bytes[..2], &[0xFF, 0xFE], "UTF-16LE BOM");
        let decoded: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        assert_eq!(String::from_utf16(&decoded).unwrap(), text);
        let wow = RegistryBackup {
            root: RegRoot::Hklm,
            view: RegView::System32,
            key_path: r"SOFTWARE\Zoom".into(),
            values: vec![],
            subkeys: vec![],
            captured_at: String::new(),
        };
        assert!(export_reg(&wow).contains("[HKLM\\Software\\Wow6432Node\\Zoom]"));
    }

    #[test]
    fn orphan_detection() {
        let reg = MemoryRegistry::new();
        fn seed(reg: &MemoryRegistry, leaf: &str, values: Vec<(&'static str, V)>) {
            reg.seed(
                RegRoot::Hklm,
                RegView::System64,
                &format!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{leaf}"),
                values,
            );
        }
        seed(
            &reg,
            "Gone",
            vec![
                ("DisplayName", V::String("Gone App".into())),
                (
                    "UninstallString",
                    V::String(r#""C:\Apps\Gone\un.exe""#.into()),
                ),
            ],
        );
        seed(
            &reg,
            "GoneDir",
            vec![
                ("DisplayName", V::String("Gone Dir".into())),
                ("InstallLocation", V::String(r"C:\Apps\GoneDir".into())),
                (
                    "UninstallString",
                    V::String(r"C:\Apps\GoneDir\un.exe".into()),
                ),
            ],
        );
        seed(
            &reg,
            "Present",
            vec![
                ("DisplayName", V::String("Present".into())),
                (
                    "UninstallString",
                    V::String(r#""C:\Apps\Present\un.exe""#.into()),
                ),
            ],
        );
        seed(
            &reg,
            "Msi",
            vec![
                ("DisplayName", V::String("Msi".into())),
                (
                    "UninstallString",
                    V::String(r"MsiExec.exe /I{01234567-89AB-CDEF-0123-456789ABCDEF}".into()),
                ),
                ("WindowsInstaller", V::Dword(1)),
            ],
        );
        seed(
            &reg,
            "NoInfo",
            vec![("DisplayName", V::String("No info".into()))],
        );
        seed(
            &reg,
            "Script",
            vec![
                ("DisplayName", V::String("Script".into())),
                (
                    "UninstallString",
                    V::String(r"C:\Apps\Script\un.bat".into()),
                ),
            ],
        );
        let exists = |path: &str| {
            path.eq_ignore_ascii_case(r"C:\Apps\Present\un.exe")
                || path.eq_ignore_ascii_case("msiexec.exe")
        };
        let orphans = find_orphan_uninstall_entries(&reg, &exists);
        let names: Vec<&str> = orphans.iter().map(|o| o.display_name.as_str()).collect();
        assert_eq!(names, vec!["Gone App", "Gone Dir", "Script"], "{names:?}");
        assert!(orphans.iter().all(|o| !o.is_msi
            && o.display_path()
                .starts_with(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\")));
        assert!(orphans[1].reason.contains("Uninstaller and installation"));
        assert!(orphans[0].reason.contains("no installation directory"));
        assert_eq!(orphans[0].publisher, None);
    }
}
