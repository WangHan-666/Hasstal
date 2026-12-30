//! Registry access abstraction.
//!
//! The [`Registry`] trait is the only way the rest of the application touches the
//! Windows registry, which keeps all higher-level logic (detection, scanning, backup,
//! restore) portable and testable against an in-memory implementation (see
//! [`crate::windows::mock::MemoryRegistry`]). The real Win32 implementation
//! (`Win32Registry`) is only compiled for Windows targets and wraps `advapi32`.
//!
//! Both registry views (`System64`/`System32`) are addressable explicitly so that
//! 32-bit applications registered under `WOW6432Node` are found on 64-bit Windows.

use serde::{Deserialize, Serialize};

use crate::utils::error::Result;

/// Well-known uninstall metadata locations (relative to a root).
pub const UNINSTALL_PATH: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
/// Run key (relative to a root).
pub const RUN_PATH: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
/// RunOnce key (relative to a root).
pub const RUNONCE_PATH: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce";

/// Predefined registry root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum RegRoot {
    /// `HKEY_LOCAL_MACHINE`
    #[default]
    Hklm,
    /// `HKEY_CURRENT_USER`
    Hkcu,
    /// `HKEY_CLASSES_ROOT` (merged view, read-only in this application)
    Hkcr,
}

impl RegRoot {
    /// Display name used in paths and messages (`HKLM`).
    pub const fn display(self) -> &'static str {
        match self {
            RegRoot::Hklm => "HKLM",
            RegRoot::Hkcu => "HKCU",
            RegRoot::Hkcr => "HKCR",
        }
    }

    /// Parse a display name (case-insensitive).
    pub fn parse(text: &str) -> Option<RegRoot> {
        match text.trim().to_ascii_uppercase().as_str() {
            "HKLM" | "HKEY_LOCAL_MACHINE" => Some(RegRoot::Hklm),
            "HKCU" | "HKEY_CURRENT_USER" => Some(RegRoot::Hkcu),
            "HKCR" | "HKEY_CLASSES_ROOT" => Some(RegRoot::Hkcr),
            _ => None,
        }
    }

    /// Full display path (`HKLM\SOFTWARE\...`).
    pub fn full_path(self, key: &str) -> String {
        if key.is_empty() {
            self.display().to_string()
        } else {
            format!("{}\\{}", self.display(), key.trim_matches('\\'))
        }
    }

    /// Split a full path into root and key path.
    pub fn split(path: &str) -> Option<(RegRoot, &str)> {
        let (root, rest) = path.split_once(['\\', '/']).unwrap_or((path, ""));
        let root = RegRoot::parse(root)?;
        Some((root, rest.trim_matches('\\')))
    }
}

/// Registry view: the 64-bit view, or the 32-bit (`WOW6432Node`) view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum RegView {
    /// Native 64-bit view.
    #[default]
    System64,
    /// 32-bit view (`KEY_WOW64_32KEY`).
    System32,
}

impl RegView {
    /// Short human-readable label.
    pub const fn label(self) -> &'static str {
        match self {
            RegView::System64 => "64-bit",
            RegView::System32 => "32-bit",
        }
    }
}

/// Access level requested when opening a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RegAccess {
    /// Read-only access (the default; no elevation required for most keys).
    Read,
    /// Read/write access (may require administrator rights for `HKLM`).
    Write,
}

/// A typed registry value payload. Types outside the well-known set are kept as [`RegValueData::Binary`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum RegValueData {
    /// `REG_NONE`
    None,
    /// `REG_SZ`
    String(String),
    /// `REG_EXPAND_SZ` (unexpanded)
    ExpandString(String),
    /// `REG_BINARY`
    Binary(Vec<u8>),
    /// `REG_DWORD` (little endian)
    Dword(u32),
    /// `REG_DWORD_BIG_ENDIAN`
    DwordBigEndian(u32),
    /// `REG_LINK`
    Link(String),
    /// `REG_MULTI_SZ`
    MultiString(Vec<String>),
    /// `REG_QWORD`
    Qword(u64),
}

impl RegValueData {
    /// Human-readable type name.
    pub const fn type_name(&self) -> &'static str {
        match self {
            RegValueData::None => "REG_NONE",
            RegValueData::String(_) => "REG_SZ",
            RegValueData::ExpandString(_) => "REG_EXPAND_SZ",
            RegValueData::Binary(_) => "REG_BINARY",
            RegValueData::Dword(_) => "REG_DWORD",
            RegValueData::DwordBigEndian(_) => "REG_DWORD_BIG_ENDIAN",
            RegValueData::Link(_) => "REG_LINK",
            RegValueData::MultiString(_) => "REG_MULTI_SZ",
            RegValueData::Qword(_) => "REG_QWORD",
        }
    }

    /// Textual preview for lists and reports (truncated by the caller if needed).
    pub fn to_display_string(&self) -> String {
        match self {
            RegValueData::None => "(empty)".to_string(),
            RegValueData::String(s) | RegValueData::ExpandString(s) | RegValueData::Link(s) => {
                s.clone()
            }
            RegValueData::Binary(b) if b.len() <= 64 => format!("{} ({} bytes)", hex(b), b.len()),
            RegValueData::Binary(b) => format!("{}… ({} bytes)", hex(&b[..64]), b.len()),
            RegValueData::Dword(v) | RegValueData::DwordBigEndian(v) => format!("0x{v:08X} ({v})"),
            RegValueData::MultiString(items) => items.join(" | "),
            RegValueData::Qword(v) => format!("0x{v:016X} ({v})"),
        }
    }

    /// The string content for string-like values (`REG_SZ`/`REG_EXPAND_SZ`/`REG_LINK`).
    pub fn as_str(&self) -> Option<&str> {
        match self {
            RegValueData::String(s) | RegValueData::ExpandString(s) | RegValueData::Link(s) => {
                Some(s)
            }
            RegValueData::MultiString(items) if items.len() == 1 => Some(&items[0]),
            _ => None,
        }
    }

    /// The numeric content for integer-like values.
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            RegValueData::Dword(v) | RegValueData::DwordBigEndian(v) => Some(u64::from(*v)),
            RegValueData::Qword(v) => Some(*v),
            RegValueData::String(s) => s.trim().parse::<u64>().ok(),
            _ => None,
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// A named registry value.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RegValue {
    /// Value name (`""` is the default value).
    pub name: String,
    /// Payload.
    pub data: RegValueData,
}

impl RegValue {
    pub fn new(name: impl Into<String>, data: RegValueData) -> Self {
        RegValue {
            name: name.into(),
            data,
        }
    }

    /// String content when the value is string-like.
    pub fn as_str(&self) -> Option<&str> {
        self.data.as_str()
    }
}

/// Summary information about a key.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RegKeyInfo {
    pub subkey_count: u32,
    pub value_count: u32,
    pub max_subkey_name_len: u32,
    pub max_value_name_len: u32,
    pub max_value_len: u32,
    /// Last write time as Unix seconds, if available.
    pub last_write: Option<u64>,
}

/// An open registry key handle.
pub trait RegistryKey: Send + Sync {
    /// Read a single value; `Ok(None)` when the value does not exist.
    fn value(&self, name: &str) -> Result<Option<RegValueData>>;

    /// All values of the key.
    fn values(&self) -> Result<Vec<RegValue>>;

    /// Names of the immediate sub keys.
    fn subkeys(&self) -> Result<Vec<String>>;

    /// Open a sub key (relative path); `Ok(None)` when it does not exist.
    fn open_subkey(&self, path: &str) -> Result<Option<Box<dyn RegistryKey>>>;

    /// Key statistics.
    fn info(&self) -> Result<RegKeyInfo>;

    /// Full display path of the key.
    fn path(&self) -> String;

    /// Whether the handle was opened with write access.
    fn is_writable(&self) -> bool;

    /// Set a value (`None` name = default value).
    fn set_value(&self, name: Option<&str>, data: &RegValueData) -> Result<()>;

    /// Delete a value.
    fn delete_value(&self, name: &str) -> Result<()>;
}

/// Registry access provider.
pub trait Registry: Send + Sync {
    /// Open a key; fails with [`crate::utils::error::Error::RegistryNotFound`] when missing.
    fn open_key(
        &self,
        root: RegRoot,
        path: &str,
        view: RegView,
        access: RegAccess,
    ) -> Result<Box<dyn RegistryKey>>;

    /// Open a key, returning `Ok(None)` when it does not exist.
    fn open_key_optional(
        &self,
        root: RegRoot,
        path: &str,
        view: RegView,
    ) -> Result<Option<Box<dyn RegistryKey>>> {
        match self.open_key(root, path, view, RegAccess::Read) {
            Ok(key) => Ok(Some(key)),
            Err(error) if error.is_not_found() => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Open or create a key with write access (creating all missing levels).
    fn create_key(&self, root: RegRoot, path: &str, view: RegView) -> Result<Box<dyn RegistryKey>>;

    /// Whether a key exists.
    fn key_exists(&self, root: RegRoot, path: &str, view: RegView) -> Result<bool> {
        Ok(self.open_key_optional(root, path, view)?.is_some())
    }

    /// Delete a key together with all of its sub keys and values (recursive).
    fn delete_key(&self, root: RegRoot, path: &str, view: RegView) -> Result<()>;
}

/// The platform registry: Win32 on Windows, an in-memory registry elsewhere (so that
/// non-Windows builds compile; they are only used for tests and diagnostics).
pub fn system_registry() -> std::sync::Arc<dyn Registry> {
    #[cfg(windows)]
    {
        std::sync::Arc::new(win32::Win32Registry)
    }
    #[cfg(not(windows))]
    {
        std::sync::Arc::new(crate::windows::mock::MemoryRegistry::new())
    }
}

#[cfg(windows)]
pub mod win32 {
    use super::*;
    use crate::utils::error::Error;
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{ERROR_SUCCESS, FILETIME, WIN32_ERROR};
    use windows::Win32::System::Registry::*;

    /// Thin Win32 implementation over `advapi32`.
    #[derive(Debug, Default, Clone, Copy)]
    pub struct Win32Registry;

    const WIN32_ERROR_ACCESS_DENIED: u32 = 5;
    const WIN32_ERROR_FILE_NOT_FOUND: u32 = 2;
    const WIN32_ERROR_PATH_NOT_FOUND: u32 = 3;

    pub fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn from_wide(buffer: &[u16]) -> String {
        let end = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
        String::from_utf16_lossy(&buffer[..end])
    }

    fn map_error(code: WIN32_ERROR, context: &str) -> Error {
        map_code(code.0, context)
    }

    fn map_code(code: u32, context: &str) -> Error {
        match code {
            WIN32_ERROR_FILE_NOT_FOUND | WIN32_ERROR_PATH_NOT_FOUND => {
                Error::RegistryNotFound(context.to_string())
            }
            WIN32_ERROR_ACCESS_DENIED => Error::AccessDenied(context.to_string()),
            other => Error::windows("registry", other, WIN32_ERROR(other).to_hresult().message()),
        }
    }

    fn check(code: WIN32_ERROR, context: &str) -> Result<()> {
        if code == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(map_error(code, context))
        }
    }

    fn null_hkey() -> HKEY {
        HKEY(std::ptr::null_mut())
    }

    fn root_handle(root: RegRoot) -> HKEY {
        match root {
            RegRoot::Hklm => HKEY_LOCAL_MACHINE,
            RegRoot::Hkcu => HKEY_CURRENT_USER,
            RegRoot::Hkcr => HKEY_CLASSES_ROOT,
        }
    }

    fn view_flag(view: RegView) -> REG_SAM_FLAGS {
        match view {
            RegView::System64 => KEY_WOW64_64KEY,
            RegView::System32 => KEY_WOW64_32KEY,
        }
    }

    fn access_flags(access: RegAccess) -> REG_SAM_FLAGS {
        match access {
            RegAccess::Read => KEY_READ,
            RegAccess::Write => KEY_READ | KEY_WRITE,
        }
    }

    fn filetime_to_unix(filetime: FILETIME) -> Option<u64> {
        let raw = (u64::from(filetime.dwHighDateTime) << 32) | u64::from(filetime.dwLowDateTime);
        raw.checked_sub(116_444_736_000_000_000)
            .map(|ticks| ticks / 10_000_000)
    }

    /// Owned key handle closed on drop.
    struct KeyHandle(HKEY);

    // SAFETY: an `HKEY` is an opaque kernel handle; the registry API may be called from
    // any thread and the handle is closed exactly once by `Drop`.
    unsafe impl Send for KeyHandle {}
    unsafe impl Sync for KeyHandle {}

    impl Drop for KeyHandle {
        fn drop(&mut self) {
            if !self.0 .0.is_null() {
                unsafe {
                    let _ = RegCloseKey(self.0);
                };
            }
        }
    }

    struct Win32Key {
        handle: KeyHandle,
        path: String,
        writable: bool,
    }

    impl RegistryKey for Win32Key {
        fn value(&self, name: &str) -> Result<Option<RegValueData>> {
            let name_wide = wide(name);
            let mut kind = REG_VALUE_TYPE(0u32);
            let mut size = 0u32;
            // Probe for size (ERROR_MORE_DATA / insufficient buffer is expected here).
            unsafe {
                let probe = RegQueryValueExW(
                    self.handle.0,
                    PCWSTR::from_raw(name_wide.as_ptr()),
                    None,
                    Some(&mut kind),
                    None,
                    Some(&mut size),
                );
                match probe.0 {
                    WIN32_ERROR_FILE_NOT_FOUND | WIN32_ERROR_PATH_NOT_FOUND => return Ok(None),
                    code if code != ERROR_SUCCESS.0 && code != 234 => {
                        return Err(map_code(code, &self.path))
                    }
                    _ => {}
                }
                let mut buffer = vec![0u8; (size as usize).max(1) + 8];
                let mut actual = buffer.len() as u32;
                let status = RegQueryValueExW(
                    self.handle.0,
                    PCWSTR::from_raw(name_wide.as_ptr()),
                    None,
                    Some(&mut kind),
                    Some(buffer.as_mut_ptr()),
                    Some(&mut actual),
                );
                check(status, &self.path)?;
                buffer.truncate(actual as usize);
                Ok(Some(decode(kind, &buffer)))
            }
        }

        fn values(&self) -> Result<Vec<RegValue>> {
            let info = self.info()?;
            let mut result = Vec::with_capacity(info.value_count as usize);
            for index in 0..info.value_count {
                let mut name = vec![0u16; info.max_value_name_len as usize + 2];
                let mut name_len = name.len() as u32;
                let mut data = vec![0u8; info.max_value_len as usize + 16];
                let mut data_len = data.len() as u32;
                let mut kind = 0u32;
                let status = unsafe {
                    RegEnumValueW(
                        self.handle.0,
                        index,
                        Some(PWSTR(name.as_mut_ptr())),
                        &mut name_len,
                        None,
                        Some(&mut kind),
                        Some(data.as_mut_ptr()),
                        Some(&mut data_len),
                    )
                };
                if status.0 == 234 {
                    // A value changed size between the query and the enumeration: grow and retry once.
                    data = vec![0u8; (data.len() * 2).max(1)];
                    data_len = data.len() as u32;
                    let retry = unsafe {
                        RegEnumValueW(
                            self.handle.0,
                            index,
                            Some(PWSTR(name.as_mut_ptr())),
                            &mut name_len,
                            None,
                            Some(&mut kind),
                            Some(data.as_mut_ptr()),
                            Some(&mut data_len),
                        )
                    };
                    check(retry, &self.path)?;
                } else {
                    check(status, &self.path)?;
                }
                name.truncate(name_len as usize);
                data.truncate(data_len as usize);
                result.push(RegValue::new(
                    from_wide(&name),
                    decode(REG_VALUE_TYPE(kind), &data),
                ));
            }
            Ok(result)
        }

        fn subkeys(&self) -> Result<Vec<String>> {
            let info = self.info()?;
            let mut result = Vec::with_capacity(info.subkey_count as usize);
            let mut name = vec![0u16; info.max_subkey_name_len as usize + 2];
            for index in 0.. {
                let mut len = name.len() as u32;
                let status = unsafe {
                    RegEnumKeyExW(
                        self.handle.0,
                        index,
                        Some(PWSTR(name.as_mut_ptr())),
                        &mut len,
                        None,
                        None,
                        None,
                        None,
                    )
                };
                if status.0 == 259 {
                    break; // ERROR_NO_MORE_ITEMS
                }
                check(status, &self.path)?;
                result.push(from_wide(&name[..len as usize]));
            }
            Ok(result)
        }

        fn open_subkey(&self, path: &str) -> Result<Option<Box<dyn RegistryKey>>> {
            let mut raw = null_hkey();
            let wide_path = wide(path);
            let status = unsafe {
                RegOpenKeyExW(
                    self.handle.0,
                    PCWSTR::from_raw(wide_path.as_ptr()),
                    None,
                    KEY_READ | view_flag(RegView::System64),
                    &mut raw,
                )
            };
            match status.0 {
                WIN32_ERROR_FILE_NOT_FOUND | WIN32_ERROR_PATH_NOT_FOUND => Ok(None),
                code => {
                    check(WIN32_ERROR(code), &self.path)?;
                    Ok(Some(Box::new(Win32Key {
                        handle: KeyHandle(raw),
                        path: format!("{}\\{}", self.path, path),
                        writable: false,
                    })))
                }
            }
        }

        fn info(&self) -> Result<RegKeyInfo> {
            let mut subkeys = 0u32;
            let mut values = 0u32;
            let mut max_subkey = 0u32;
            let mut max_class = 0u32;
            let mut max_name = 0u32;
            let mut max_data = 0u32;
            let mut security = 0u32;
            let mut filetime = FILETIME {
                dwLowDateTime: 0,
                dwHighDateTime: 0,
            };
            let status = unsafe {
                RegQueryInfoKeyW(
                    self.handle.0,
                    None,
                    None,
                    None,
                    Some(&mut subkeys),
                    Some(&mut max_subkey),
                    Some(&mut max_class),
                    Some(&mut values),
                    Some(&mut max_name),
                    Some(&mut max_data),
                    Some(&mut security),
                    Some(&mut filetime),
                )
            };
            check(status, &self.path)?;
            Ok(RegKeyInfo {
                subkey_count: subkeys,
                value_count: values,
                max_subkey_name_len: max_subkey,
                max_value_name_len: max_name,
                max_value_len: max_data,
                last_write: filetime_to_unix(filetime),
            })
        }

        fn path(&self) -> String {
            self.path.clone()
        }

        fn is_writable(&self) -> bool {
            self.writable
        }

        fn set_value(&self, name: Option<&str>, data: &RegValueData) -> Result<()> {
            if !self.writable {
                return Err(Error::AccessDenied(self.path.clone()));
            }
            let (kind, bytes) = encode(data);
            let name_wide = wide(name.unwrap_or(""));
            let status = unsafe {
                RegSetValueExW(
                    self.handle.0,
                    PCWSTR::from_raw(name_wide.as_ptr()),
                    None,
                    kind,
                    Some(&bytes),
                )
            };
            check(status, &self.path)
        }

        fn delete_value(&self, name: &str) -> Result<()> {
            if !self.writable {
                return Err(Error::AccessDenied(self.path.clone()));
            }
            let name_wide = wide(name);
            let status =
                unsafe { RegDeleteValueW(self.handle.0, PCWSTR::from_raw(name_wide.as_ptr())) };
            check(status, &self.path)
        }
    }

    impl Registry for Win32Registry {
        fn open_key(
            &self,
            root: RegRoot,
            path: &str,
            view: RegView,
            access: RegAccess,
        ) -> Result<Box<dyn RegistryKey>> {
            let wide_path = wide(path);
            let mut raw = null_hkey();
            let status = unsafe {
                RegOpenKeyExW(
                    root_handle(root),
                    PCWSTR::from_raw(wide_path.as_ptr()),
                    None,
                    access_flags(access) | view_flag(view),
                    &mut raw,
                )
            };
            let context = root.full_path(path);
            check(status, &context)?;
            Ok(Box::new(Win32Key {
                handle: KeyHandle(raw),
                path: context,
                writable: access == RegAccess::Write,
            }))
        }

        fn create_key(
            &self,
            root: RegRoot,
            path: &str,
            view: RegView,
        ) -> Result<Box<dyn RegistryKey>> {
            let wide_path = wide(path);
            let mut raw = null_hkey();
            let mut disposition = REG_CREATE_KEY_DISPOSITION(0u32);
            let status = unsafe {
                RegCreateKeyExW(
                    root_handle(root),
                    PCWSTR::from_raw(wide_path.as_ptr()),
                    None,
                    PCWSTR::null(),
                    REG_OPTION_NON_VOLATILE,
                    KEY_READ | KEY_WRITE | view_flag(view),
                    None,
                    &mut raw,
                    Some(&mut disposition),
                )
            };
            let context = root.full_path(path);
            check(status, &context)?;
            Ok(Box::new(Win32Key {
                handle: KeyHandle(raw),
                path: context,
                writable: true,
            }))
        }

        fn delete_key(&self, root: RegRoot, path: &str, view: RegView) -> Result<()> {
            let (parent, leaf) = split_leaf(path)?;
            let parent_wide = wide(&parent);
            let mut raw = null_hkey();
            let context = root.full_path(path);
            unsafe {
                let status = RegOpenKeyExW(
                    root_handle(root),
                    PCWSTR::from_raw(parent_wide.as_ptr()),
                    None,
                    access_flags(RegAccess::Write) | view_flag(view),
                    &mut raw,
                );
                check(status, &context)?;
                let parent_key = KeyHandle(raw);
                let leaf_wide = wide(&leaf);
                let status = RegDeleteTreeW(parent_key.0, PCWSTR::from_raw(leaf_wide.as_ptr()));
                check(status, &context)
            }
        }
    }

    fn split_leaf(path: &str) -> Result<(String, String)> {
        match path.trim_matches('\\').rfind('\\') {
            Some(index) => {
                let (parent, leaf) = path.split_at(index + 1);
                Ok((parent.trim_end_matches('\\').to_string(), leaf.to_string()))
            }
            None => Err(Error::InvalidPath(format!(
                "\"{path}\" denotes a top-level key that cannot be deleted"
            ))),
        }
    }

    fn decode(kind: REG_VALUE_TYPE, bytes: &[u8]) -> RegValueData {
        match kind.0 {
            1 => RegValueData::String(string_from_utf16(bytes)),
            2 => RegValueData::ExpandString(string_from_utf16(bytes)),
            4 if bytes.len() >= 4 => {
                RegValueData::Dword(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
            }
            5 if bytes.len() >= 4 => RegValueData::DwordBigEndian(u32::from_be_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3],
            ])),
            6 => RegValueData::Link(string_from_utf16(bytes)),
            7 => RegValueData::MultiString(string_list_from_utf16(bytes)),
            11 if bytes.len() >= 8 => RegValueData::Qword(u64::from_le_bytes(
                bytes[..8].try_into().expect("8 bytes checked"),
            )),
            0 => RegValueData::None,
            _ => RegValueData::Binary(bytes.to_vec()),
        }
    }

    fn encode(data: &RegValueData) -> (REG_VALUE_TYPE, Vec<u8>) {
        match data {
            RegValueData::None => (REG_VALUE_TYPE(0u32), Vec::new()),
            RegValueData::String(s) => (REG_SZ, utf16_bytes(s, true)),
            RegValueData::ExpandString(s) => (REG_EXPAND_SZ, utf16_bytes(s, true)),
            RegValueData::Link(s) => (REG_VALUE_TYPE(6u32), utf16_bytes(s, true)),
            RegValueData::MultiString(items) => (REG_MULTI_SZ, utf16_multi(items)),
            RegValueData::Binary(b) => (REG_BINARY, b.clone()),
            RegValueData::Dword(v) => (REG_DWORD, v.to_le_bytes().to_vec()),
            RegValueData::DwordBigEndian(v) => (REG_DWORD_BIG_ENDIAN, v.to_be_bytes().to_vec()),
            RegValueData::Qword(v) => (REG_QWORD, v.to_le_bytes().to_vec()),
        }
    }

    /// Decode UTF-16 bytes, dropping the terminating NUL.
    pub fn string_from_utf16(bytes: &[u8]) -> String {
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        from_wide(&units)
    }

    fn string_list_from_utf16(bytes: &[u8]) -> Vec<String> {
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        let mut items = Vec::new();
        let mut current = Vec::new();
        for unit in units {
            if unit == 0 {
                if current.is_empty() {
                    break; // terminating empty string
                }
                items.push(from_wide(&current));
                current.clear();
            } else {
                current.push(unit);
            }
        }
        if !current.is_empty() {
            items.push(from_wide(&current));
        }
        items
    }

    fn utf16_bytes(text: &str, terminate: bool) -> Vec<u8> {
        text.encode_utf16()
            .chain(terminate.then(|| std::iter::once(0)).into_iter().flatten())
            .flat_map(u16::to_le_bytes)
            .collect()
    }

    fn utf16_multi(items: &[String]) -> Vec<u8> {
        let mut out = Vec::new();
        for item in items {
            out.extend(item.encode_utf16().flat_map(u16::to_le_bytes));
            out.extend(0u16.to_le_bytes());
        }
        out.extend(0u16.to_le_bytes());
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_paths_round_trip() {
        assert_eq!(RegRoot::parse("hklm"), Some(RegRoot::Hklm));
        assert_eq!(RegRoot::parse("HKEY_CURRENT_USER"), Some(RegRoot::Hkcu));
        assert_eq!(RegRoot::parse("nope"), None);
        assert_eq!(RegRoot::Hklm.full_path(r"SOFTWARE\X"), r"HKLM\SOFTWARE\X");
        assert_eq!(RegRoot::Hkcu.full_path(""), "HKCU");
        assert_eq!(
            RegRoot::split("HKCU\\Software\\Zoom"),
            Some((RegRoot::Hkcu, "Software\\Zoom"))
        );
        assert_eq!(RegRoot::split("HKLM"), Some((RegRoot::Hklm, "")));
        assert_eq!(RegRoot::split("Bad\\x"), None);
    }

    #[test]
    fn value_data_helpers() {
        assert_eq!(RegValueData::String("a".into()).type_name(), "REG_SZ");
        assert_eq!(RegValueData::Dword(5).as_u64(), Some(5));
        assert_eq!(RegValueData::String("42".into()).as_u64(), Some(42));
        assert_eq!(RegValueData::Binary(vec![1]).as_u64(), None);
        let long = RegValueData::Binary(vec![0u8; 100]);
        assert!(long.to_display_string().ends_with("… (100 bytes)"));
        assert_eq!(
            RegValueData::Dword(255).to_display_string(),
            "0x000000FF (255)"
        );
        assert_eq!(
            RegValueData::MultiString(vec!["a".into(), "b".into()]).to_display_string(),
            "a | b"
        );
        assert_eq!(
            RegValueData::MultiString(vec!["only".into()]).as_str(),
            Some("only")
        );
        let json = serde_json::to_string(&RegValueData::Qword(7)).unwrap();
        assert_eq!(
            serde_json::from_str::<RegValueData>(&json).unwrap(),
            RegValueData::Qword(7)
        );
    }
}
