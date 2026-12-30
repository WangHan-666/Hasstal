//! Minimal, defensive parser for Windows Shell Links (`.lnk`).
//!
//! Only the fields needed for ownership analysis are extracted: target path, arguments,
//! working directory, icon location and description. Everything is bounds-checked; a
//! truncated or exotic link yields `Err` or `None` fields instead of a panic.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::utils::error::{Error, Result};

const HEADER_SIZE: usize = 0x4C;
const FLAG_HAS_TARGET_ID_LIST: u32 = 0x1;
const FLAG_HAS_LINK_INFO: u32 = 0x2;
const FLAG_HAS_NAME: u32 = 0x4;
const FLAG_HAS_RELATIVE_PATH: u32 = 0x8;
const FLAG_HAS_WORKING_DIR: u32 = 0x10;
const FLAG_HAS_ARGUMENTS: u32 = 0x20;
const FLAG_HAS_ICON_LOCATION: u32 = 0x40;
const FLAG_IS_UNICODE: u32 = 0x80;
const LINKINFO_UNICODE_FLAG: u32 = 0x4;
const ATTRIBUTE_DIRECTORY: u32 = 0x10;

/// Fields of interest from a `.lnk` file.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Shortcut {
    /// Absolute target path when the link carries a local base path.
    pub target: Option<String>,
    pub arguments: Option<String>,
    pub working_dir: Option<String>,
    pub icon_location: Option<String>,
    pub description: Option<String>,
    /// Target is a directory.
    pub target_is_directory: bool,
}

struct Cursor<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Cursor<'a> {
    fn u16(&mut self) -> Result<u16> {
        let bytes = self.take(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Result<u32> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn take(&mut self, count: usize) -> Result<&'a [u8]> {
        let end = self
            .position
            .checked_add(count)
            .ok_or_else(|| Error::Format("lnk: length overflow".into()))?;
        let slice = self
            .bytes
            .get(self.position..end)
            .ok_or_else(|| Error::Format("lnk: unexpected end of file".into()))?;
        self.position = end;
        Ok(slice)
    }

    fn skip(&mut self, count: usize) -> Result<()> {
        self.take(count).map(|_| ())
    }
}

/// Parse a Shell Link file.
pub fn parse_lnk(bytes: &[u8]) -> Result<Shortcut> {
    if bytes.len() < HEADER_SIZE {
        return Err(Error::Format("lnk: file too small".into()));
    }
    let mut cursor = Cursor { bytes, position: 0 };
    let header_size = cursor.u32()? as usize;
    if header_size < HEADER_SIZE {
        return Err(Error::Format("lnk: invalid header size".into()));
    }
    cursor.skip(16)?; // LinkCLSID
    let flags = cursor.u32()?;
    let attributes = cursor.u32()?;
    cursor.skip(24)?; // creation / access / write time
    cursor.skip(12)?; // file size, icon index, hot key
    cursor.skip(10)?; // reserved
    if header_size > HEADER_SIZE {
        cursor.skip(header_size - HEADER_SIZE)?;
    }
    let unicode = flags & FLAG_IS_UNICODE != 0;

    if flags & FLAG_HAS_TARGET_ID_LIST != 0 {
        let size = cursor.u16()? as usize;
        cursor.skip(size)?;
    }

    let mut shortcut = Shortcut {
        target_is_directory: attributes & ATTRIBUTE_DIRECTORY != 0,
        ..Shortcut::default()
    };

    if flags & FLAG_HAS_LINK_INFO != 0 {
        shortcut.target = parse_link_info(&mut cursor)?;
    }

    let strings = [
        (FLAG_HAS_NAME, 0usize),
        (FLAG_HAS_RELATIVE_PATH, 1),
        (FLAG_HAS_WORKING_DIR, 2),
        (FLAG_HAS_ARGUMENTS, 3),
        (FLAG_HAS_ICON_LOCATION, 4),
    ];
    for (flag, slot) in strings {
        if flags & flag == 0 {
            continue;
        }
        let text = read_string(&mut cursor, unicode)?;
        match slot {
            0 => shortcut.description = text,
            2 => shortcut.working_dir = text,
            3 => shortcut.arguments = text,
            4 => shortcut.icon_location = text,
            _ => {}
        }
    }
    Ok(shortcut)
}

fn parse_link_info(cursor: &mut Cursor<'_>) -> Result<Option<String>> {
    let start = cursor.position;
    let size = cursor.u32()? as usize;
    let header_size = cursor.u32()? as usize;
    let flags = cursor.u32()?;
    let _volume_id_offset = cursor.u32()?;
    let local_base_path_offset = cursor.u32()? as usize;
    cursor.skip(8)?; // common network relative link offset, common path suffix offset
    let local_base_path_unicode = if header_size >= 0x24 {
        cursor.u32()? as usize
    } else {
        0
    };
    cursor.position = start.saturating_add(size);
    let Some(info) = cursor.bytes.get(start..start.saturating_add(size)) else {
        return Ok(None);
    };
    if flags & LINKINFO_UNICODE_FLAG != 0 && local_base_path_unicode != 0 {
        if let Some(text) = read_utf16_z(info, local_base_path_unicode) {
            return Ok(Some(text));
        }
    }
    if local_base_path_offset != 0 {
        if let Some(text) = read_ansi_z(info, local_base_path_offset) {
            return Ok(Some(text));
        }
    }
    Ok(None)
}

fn read_string(cursor: &mut Cursor<'_>, unicode: bool) -> Result<Option<String>> {
    let count = cursor.u16()? as usize;
    if count == 0 {
        return Ok(None);
    }
    if unicode {
        let bytes = cursor.take(count * 2)?;
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        Ok(Some(String::from_utf16_lossy(&units)))
    } else {
        let bytes = cursor.take(count)?;
        Ok(Some(bytes.iter().map(|&b| b as char).collect()))
    }
}

fn read_utf16_z(bytes: &[u8], offset: usize) -> Option<String> {
    let slice = bytes.get(offset..)?;
    let mut units = Vec::new();
    for pair in slice.as_chunks::<2>().0 {
        let unit = u16::from_le_bytes([pair[0], pair[1]]);
        if unit == 0 {
            break;
        }
        units.push(unit);
    }
    Some(String::from_utf16_lossy(&units))
}

fn read_ansi_z(bytes: &[u8], offset: usize) -> Option<String> {
    let slice = bytes.get(offset..)?;
    let text = slice
        .iter()
        .take_while(|&&b| b != 0)
        .map(|&b| b as char)
        .collect::<String>();
    (!text.is_empty()).then_some(text)
}

/// Read and parse a `.lnk` file from disk.
pub fn read_lnk(path: &Path) -> Result<Shortcut> {
    let bytes = std::fs::read(path)
        .map_err(|source| Error::io(path.to_string_lossy().to_string(), source))?;
    parse_lnk(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u16le(out: &mut Vec<u8>, value: u16) {
        out.extend(value.to_le_bytes());
    }

    fn u32le(out: &mut Vec<u8>, value: u32) {
        out.extend(value.to_le_bytes());
    }

    fn header(out: &mut Vec<u8>, flags: u32, attributes: u32) {
        u32le(out, HEADER_SIZE as u32);
        out.extend([0u8; 16]);
        u32le(out, flags);
        u32le(out, attributes);
        out.extend([0u8; 24 + 12 + 10]);
    }

    /// Unicode `.lnk` with a LinkInfo block (both ANSI and Unicode base paths).
    pub(crate) fn unicode_link(target: &str, args: &str) -> Vec<u8> {
        let ansi = format!("{target}\0").into_bytes();
        let units: Vec<u16> = target.encode_utf16().chain(std::iter::once(0)).collect();
        let ansi_offset = 0x24;
        let unicode_offset = ansi_offset + ansi.len();
        let size = unicode_offset + units.len() * 2;
        let mut bytes = Vec::new();
        header(
            &mut bytes,
            FLAG_HAS_LINK_INFO
                | FLAG_HAS_NAME
                | FLAG_HAS_WORKING_DIR
                | FLAG_HAS_ARGUMENTS
                | FLAG_IS_UNICODE,
            0x20,
        );
        u32le(&mut bytes, size as u32);
        u32le(&mut bytes, 0x24); // HeaderSize
        u32le(&mut bytes, 0x1 | LINKINFO_UNICODE_FLAG);
        u32le(&mut bytes, 0x20); // VolumeIDOffset
        u32le(&mut bytes, ansi_offset as u32);
        u32le(&mut bytes, 0); // CommonNetworkRelativeLinkOffset
        u32le(&mut bytes, 0); // CommonPathSuffixOffset
        u32le(&mut bytes, unicode_offset as u32); // LocalBasePathOffsetUnicode
        u32le(&mut bytes, 0); // CommonPathSuffixUnicode
        bytes.extend(ansi);
        for unit in units {
            u16le(&mut bytes, unit);
        }
        for text in ["My App", r"C:\Work", args] {
            let units: Vec<u16> = text.encode_utf16().collect();
            u16le(&mut bytes, units.len() as u16);
            for unit in units {
                u16le(&mut bytes, unit);
            }
        }
        bytes
    }

    #[test]
    fn parses_unicode_link_with_link_info() {
        let shortcut = parse_lnk(&unicode_link(
            r"C:\Program Files\My App\app.exe",
            "--silent",
        ))
        .unwrap();
        assert_eq!(
            shortcut.target.as_deref(),
            Some(r"C:\Program Files\My App\app.exe")
        );
        assert_eq!(shortcut.arguments.as_deref(), Some("--silent"));
        assert_eq!(shortcut.working_dir.as_deref(), Some(r"C:\Work"));
        assert_eq!(shortcut.description.as_deref(), Some("My App"));
        assert!(!shortcut.target_is_directory);
    }

    #[test]
    fn rejects_garbage_and_tolerates_truncation() {
        assert!(parse_lnk(&[0u8; 10]).is_err());
        let mut small_header = Vec::new();
        u32le(&mut small_header, 0x10);
        assert!(parse_lnk(&small_header).is_err());
        let full = unicode_link(r"C:\x.exe", "");
        let truncated = &full[..full.len() - 3];
        let result = parse_lnk(truncated);
        assert!(
            result.is_err() || result.unwrap().arguments.is_none(),
            "never panics on truncation"
        );
    }

    #[test]
    fn ansi_only_link_uses_ansi_base_path() {
        let mut bytes = Vec::new();
        header(
            &mut bytes,
            FLAG_HAS_LINK_INFO | FLAG_HAS_TARGET_ID_LIST,
            0x10,
        );
        u16le(&mut bytes, 3);
        bytes.extend([1, 2, 3]);
        let path = b"C:\\old.exe\0";
        u32le(&mut bytes, (0x1C + path.len()) as u32);
        u32le(&mut bytes, 0x1C);
        u32le(&mut bytes, 0x1);
        u32le(&mut bytes, 0x10);
        u32le(&mut bytes, 0x1C);
        u32le(&mut bytes, 0);
        u32le(&mut bytes, 0);
        bytes.extend(path);
        let shortcut = parse_lnk(&bytes).unwrap();
        assert_eq!(shortcut.target.as_deref(), Some("C:\\old.exe"));
        assert!(shortcut.target_is_directory);
    }
}
