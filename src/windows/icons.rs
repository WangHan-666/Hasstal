//! Icon extraction without shell APIs: `.ico` files and icon groups embedded in PE
//! executables are parsed directly. Icons are only used for display; nothing here ever
//! executes or loads a library.

use crate::utils::error::{Error, Result};

/// An RGBA (non-premultiplied, top-down) bitmap.
#[derive(Debug, Clone, PartialEq)]
pub struct RgbaIcon {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

const PNG_SIGNATURE: &[u8; 8] = &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
const RT_ICON: u32 = 3;
const RT_GROUP_ICON: u32 = 14;
const DIRECTORY_ENTRY: u32 = 0x8000_0000;

fn u16_at(bytes: &[u8], offset: usize) -> Result<u16> {
    let slice = bytes.get(offset..offset + 2).ok_or_else(malformed)?;
    Ok(u16::from_le_bytes(slice.try_into().expect("2 bytes")))
}

fn u32_at(bytes: &[u8], offset: usize) -> Result<u32> {
    let slice = bytes.get(offset..offset + 4).ok_or_else(malformed)?;
    Ok(u32::from_le_bytes(slice.try_into().expect("4 bytes")))
}

fn malformed() -> Error {
    Error::Format("truncated or malformed image data".into())
}

/// Parse `.ico` bytes and return every image in the file.
pub fn decode_ico(bytes: &[u8]) -> Result<Vec<RgbaIcon>> {
    if u16_at(bytes, 0)? != 0 || u16_at(bytes, 2)? != 1 {
        return Err(Error::Format("ico: not an icon file".into()));
    }
    let count = u16_at(bytes, 4)? as usize;
    let mut images = Vec::with_capacity(count.min(64));
    for index in 0..count {
        let entry = 6 + index * 16;
        let width = *bytes.get(entry).ok_or_else(malformed)?;
        let size = u32_at(bytes, entry + 8)? as usize;
        let offset = u32_at(bytes, entry + 12)? as usize;
        let data = bytes
            .get(offset..offset.saturating_add(size))
            .ok_or_else(malformed)?;
        if let Some(image) = decode_image(data, width) {
            images.push(image);
        }
    }
    Ok(images)
}

/// Pick the image closest to `preferred` pixels (larger wins on ties).
pub fn pick_icon(images: &[RgbaIcon], preferred: u32) -> Option<&RgbaIcon> {
    images.iter().min_by_key(|image| {
        let distance = (i64::from(image.width) - i64::from(preferred)).abs()
            + (i64::from(image.height) - i64::from(preferred)).abs();
        (distance, -(image.width as i64) * i64::from(image.height))
    })
}

fn decode_image(data: &[u8], declared_width: u8) -> Option<RgbaIcon> {
    if data.starts_with(PNG_SIGNATURE) {
        let image = image::load_from_memory(data).ok()?;
        let rgba = image.to_rgba8();
        return Some(RgbaIcon {
            width: rgba.width(),
            height: rgba.height(),
            rgba: rgba.into_raw(),
        });
    }
    decode_dib(data, declared_width).ok()
}

/// Decode an icon DIB (`BITMAPINFOHEADER` with doubled height, XOR data, AND mask).
pub fn decode_dib(data: &[u8], _declared_width: u8) -> Result<RgbaIcon> {
    let header_size = u32_at(data, 0)? as usize;
    if !(36..=124).contains(&header_size) {
        return Err(Error::Format("dib: unsupported header".into()));
    }
    let width = u32_at(data, 4)? as usize;
    let doubled_height = u32_at(data, 8)? as usize;
    let bit_count = u16_at(data, 14)?;
    if u32_at(data, 16)? != 0
        || width == 0
        || doubled_height == 0
        || width > 4096
        || doubled_height > 8192
    {
        return Err(Error::Format("dib: unsupported bitmap".into()));
    }
    let height = (doubled_height / 2).max(1);
    let colors = match u32_at(data, 32)? as usize {
        0 => match bit_count {
            1 => 2,
            4 => 16,
            8 => 256,
            _ => 0,
        },
        count => count,
    };
    let mut palette = Vec::new();
    if colors > 0 && matches!(bit_count, 1 | 4 | 8) {
        for index in 0..colors.min(256) {
            let offset = header_size + index * 4;
            let blue = *data.get(offset).ok_or_else(malformed)?;
            let green = *data.get(offset + 1).ok_or_else(malformed)?;
            let red = *data.get(offset + 2).ok_or_else(malformed)?;
            palette.push([red, green, blue, 255]);
        }
    }
    let bits_offset = header_size + palette.len() * 4;
    let row_bytes = match bit_count {
        32 => width * 4,
        24 => (width * 3).div_ceil(4) * 4,
        n => (width * n as usize).div_ceil(32) * 4,
    };
    let xor_len = row_bytes * height;
    let xor = data
        .get(bits_offset..bits_offset + xor_len)
        .ok_or_else(malformed)?;
    let mask_row = width.div_ceil(32) * 4;
    let and = data
        .get(bits_offset + xor_len..bits_offset + xor_len + mask_row * height)
        .ok_or_else(malformed)?;
    let mut rgba = Vec::with_capacity(width * height * 4);
    for y in 0..height {
        let source_row = height - 1 - y; // bottom-up
        let xor_row = &xor[source_row * row_bytes..(source_row + 1) * row_bytes];
        let mask = &and[source_row * mask_row..(source_row + 1) * mask_row];
        for x in 0..width {
            let (r, g, b, mut a) = match bit_count {
                32 => (
                    xor_row[x * 4 + 2],
                    xor_row[x * 4 + 1],
                    xor_row[x * 4],
                    xor_row[x * 4 + 3],
                ),
                24 => (xor_row[x * 3 + 2], xor_row[x * 3 + 1], xor_row[x * 3], 255),
                8 | 4 | 1 => {
                    let index = match bit_count {
                        8 => xor_row[x],
                        4 => {
                            let byte = xor_row[x / 2];
                            if x % 2 == 0 {
                                byte >> 4
                            } else {
                                byte & 0x0F
                            }
                        }
                        _ => (xor_row[x / 8] >> (7 - (x % 8))) & 1,
                    } as usize;
                    let color = palette.get(index).copied().unwrap_or([0, 0, 0, 255]);
                    (color[0], color[1], color[2], 255)
                }
                _ => return Err(Error::Format("dib: unsupported bit depth".into())),
            };
            if mask[x / 8] & (0x80 >> (x % 8)) != 0 {
                a = 0;
            }
            rgba.extend_from_slice(&[r, g, b, a]);
        }
    }
    Ok(RgbaIcon {
        width: width as u32,
        height: height as u32,
        rgba,
    })
}

/// Prefer 32x32 (or nearby) icons with an alpha channel.
fn icon_score(width: u32, bit_count: u16) -> u8 {
    let size_score = match width {
        32 => 50,
        48 => 45,
        0 | 64 => 44,
        24 => 40,
        16 => 30,
        other if other > 64 => 20,
        _ => 25,
    };
    (size_score + if bit_count == 32 { 30 } else { 0 }).min(255) as u8
}

/// Extract the icon group `index` from a PE file (`.exe`, `.dll`, ...).
pub fn extract_pe_icon(bytes: &[u8], index: usize) -> Result<Option<RgbaIcon>> {
    let pe = PeFile::parse(bytes)?;
    let Some(root) = pe.resource_directory() else {
        return Ok(None);
    };
    let Some(groups) = root.directory_by_id(RT_GROUP_ICON)? else {
        return Ok(None);
    };
    let mut group_offsets: Vec<u32> = groups
        .entries()?
        .into_iter()
        .filter(ResEntry::is_directory)
        .map(|entry| entry.offset & !DIRECTORY_ENTRY)
        .collect();
    group_offsets.sort_unstable();
    let Some(target) = group_offsets.get(index).or_else(|| group_offsets.first()) else {
        return Ok(None);
    };
    let group = root.open_dir(*target);
    let entries = group.entries()?;
    let Some(first) = entries.first() else {
        return Ok(None);
    };
    let data = root.data_entry(first.offset & !DIRECTORY_ENTRY)?;
    if data.len() < 6 {
        return Ok(None);
    }
    let count = u16::from_le_bytes([data[4], data[5]]) as usize;
    let mut best: Option<(u8, u8, Vec<u8>)> = None;
    let icons = match root.directory_by_id(RT_ICON)? {
        Some(icons) => icons,
        None => return Ok(None),
    };
    for n in 0..count.min(32) {
        let entry = 6 + n * 14;
        if entry + 14 > data.len() {
            break;
        }
        let width = data[entry];
        let bit_count = u16::from_le_bytes([data[entry + 6], data[entry + 7]]);
        let icon_id = u32::from(u16::from_le_bytes([data[entry + 12], data[entry + 13]]));
        let Some(icon_dir) = icons.directory_by_id(icon_id)? else {
            continue;
        };
        for leaf in icon_dir.entries()? {
            let raw = root.data_entry(leaf.offset & !DIRECTORY_ENTRY)?;
            let score = icon_score(u32::from(width), bit_count);
            if best.as_ref().is_none_or(|(current, ..)| score > *current) {
                best = Some((score, width, raw.to_vec()));
            }
        }
    }
    match best {
        Some((_, width, raw)) => Ok(decode_image(&raw, width)),
        None => Ok(None),
    }
}

/// Load the best icon referenced by a `DisplayIcon` value (`path[,index]`).
pub fn load_icon(path: &str, index: i32) -> Result<RgbaIcon> {
    let bytes = std::fs::read(path)
        .map_err(|source| Error::io(crate::utils::validator::redact(path), source))?;
    if path.to_lowercase().ends_with(".ico") {
        let images = decode_ico(&bytes)?;
        return pick_icon(&images, 32)
            .cloned()
            .ok_or_else(|| Error::Format("ico: no images".into()));
    }
    extract_pe_icon(&bytes, index.max(0) as usize)?
        .ok_or_else(|| Error::Format("pe: no icon found".into()))
}

/// Minimal PE reader limited to the resource directory.
struct PeFile<'a> {
    bytes: &'a [u8],
    resource: Option<(u32, u32)>,
    /// (virtual address, virtual size, raw pointer, raw size)
    sections: Vec<(u32, u32, u32, u32)>,
}

impl<'a> PeFile<'a> {
    fn parse(bytes: &'a [u8]) -> Result<Self> {
        let pe_offset = u32_at(bytes, 0x3C)? as usize;
        if bytes.get(pe_offset..pe_offset + 4) != Some(b"PE\0\0") {
            return Err(Error::Format("pe: signature missing".into()));
        }
        let coff = pe_offset + 4;
        let section_count = u16_at(bytes, coff + 2)? as usize;
        let optional_size = u16_at(bytes, coff + 16)? as usize;
        let optional = coff + 20;
        let directory = match u16_at(bytes, optional)? {
            0x10B => optional + 96,
            0x20B => optional + 112,
            _ => return Err(Error::Format("pe: unknown optional header".into())),
        };
        let rva = u32_at(bytes, directory + 2 * 8)?;
        let size = u32_at(bytes, directory + 2 * 8 + 4)?;
        let mut sections = Vec::with_capacity(section_count.min(96));
        for index in 0..section_count {
            let at = optional + optional_size + index * 40;
            sections.push((
                u32_at(bytes, at + 12)?,
                u32_at(bytes, at + 8)?,
                u32_at(bytes, at + 20)?,
                u32_at(bytes, at + 16)?,
            ));
        }
        Ok(PeFile {
            bytes,
            resource: (rva != 0).then_some((rva, size)),
            sections,
        })
    }

    fn rva_to_offset(&self, rva: u32) -> Result<usize> {
        for (address, virtual_size, raw, raw_size) in &self.sections {
            let span = (*virtual_size).max(*raw_size) as u64;
            if u64::from(rva) >= u64::from(*address) && u64::from(rva) < u64::from(*address) + span
            {
                return Ok((*raw + (rva - *address)) as usize);
            }
        }
        Err(Error::Format("pe: RVA outside sections".into()))
    }

    fn resource_directory(&self) -> Option<ResourceDir<'_>> {
        let (rva, size) = self.resource?;
        let start = self.rva_to_offset(rva).ok()?;
        Some(ResourceDir {
            pe: self,
            root_start: start,
            start,
            size: size as usize,
        })
    }
}

struct ResourceDir<'a> {
    pe: &'a PeFile<'a>,
    // File offset of the resource section; all directory and data entry offsets are
    // relative to it.
    root_start: usize,
    // File offset of this directory.
    start: usize,
    // Size of the resource section.
    size: usize,
}

struct ResEntry {
    id: u32,
    offset: u32,
}

impl ResEntry {
    fn is_directory(&self) -> bool {
        self.offset & DIRECTORY_ENTRY != 0
    }
}

impl<'a> ResourceDir<'a> {
    fn entries(&self) -> Result<Vec<ResEntry>> {
        let end = self.start.saturating_add(self.size);
        let named = u16_at(self.pe.bytes, self.start + 12)? as usize;
        let ids = u16_at(self.pe.bytes, self.start + 14)? as usize;
        let mut out = Vec::with_capacity(named + ids);
        for index in 0..(named + ids).min(4096) {
            let at = self.start + 16 + index * 8;
            if at + 8 > end {
                break;
            }
            out.push(ResEntry {
                id: u32_at(self.pe.bytes, at)? & !DIRECTORY_ENTRY,
                offset: u32_at(self.pe.bytes, at + 4)?,
            });
        }
        Ok(out)
    }

    fn directory_by_id(&self, kind: u32) -> Result<Option<ResourceDir<'a>>> {
        Ok(self
            .entries()?
            .into_iter()
            .find(|entry| entry.is_directory() && entry.id == kind)
            .map(|entry| self.open_dir(entry.offset & !DIRECTORY_ENTRY)))
    }

    fn open_dir(&self, relative: u32) -> ResourceDir<'a> {
        ResourceDir {
            pe: self.pe,
            root_start: self.root_start,
            start: self.root_start + relative as usize,
            size: self.size.saturating_sub(relative as usize),
        }
    }

    fn data_entry(&self, relative: u32) -> Result<&'a [u8]> {
        let at = self.root_start + relative as usize;
        let rva = u32_at(self.pe.bytes, at)?;
        let size = u32_at(self.pe.bytes, at + 4)? as usize;
        let offset = self.pe.rva_to_offset(rva)?;
        self.pe
            .bytes
            .get(offset..offset.saturating_add(size))
            .ok_or_else(malformed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2x2 32-bit icon DIB: top row red/green opaque, bottom row white opaque, blue transparent.
    fn dib() -> Vec<u8> {
        let mut out = Vec::new();
        out.extend(40u32.to_le_bytes()); // header size
        out.extend(2i32.to_le_bytes()); // width
        out.extend(4i32.to_le_bytes()); // doubled height
        out.extend(1u16.to_le_bytes()); // planes
        out.extend(32u16.to_le_bytes()); // bit count
        out.extend(0u32.to_le_bytes()); // BI_RGB
        out.extend([0u8; 20]); // image size, resolution, colors used/important
        out.extend([255u8, 255, 255, 255, 255, 0, 0, 255]); // bottom row (first in memory): white, blue
        out.extend([0u8, 0, 255, 255, 0, 255, 0, 255]); // top row
        out.extend([0b0100_0000u8, 0, 0, 0]); // bottom mask row: blue transparent
        out.extend([0u8, 0, 0, 0]); // top mask row
        out
    }

    fn ico(bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend([0u8, 0, 1, 0, 1, 0]); // reserved, type icon, one image
        out.extend([2u8, 2, 0, 0]); // width, height, colors, reserved
        out.extend(1u16.to_le_bytes()); // planes
        out.extend(32u16.to_le_bytes()); // bit count
        out.extend((bytes.len() as u32).to_le_bytes());
        out.extend(22u32.to_le_bytes()); // offset
        out.extend(bytes);
        out
    }

    /// A minimal PE32 file with one `.rsrc` section containing RT_GROUP_ICON -> RT_ICON.
    ///
    /// Resource layout (offsets relative to the section): 0x00 root, 0x20 group type
    /// dir, 0x38 icon type dir, 0x50 group-lang dir, 0x68 icon-lang dir, 0x80/0x90
    /// data entries, then the group data (0xA0) and the icon data.
    fn pe_with_icon() -> Vec<u8> {
        let icon = dib();
        let mut group = Vec::new();
        group.extend([0u8, 0, 1, 0, 1, 0]); // reserved, type icon, count 1
        group.extend([2u8, 2, 0, 0]); // width, height, colors, reserved
        group.extend(1u16.to_le_bytes()); // planes
        group.extend(32u16.to_le_bytes()); // bit count
        group.extend((icon.len() as u32).to_le_bytes());
        group.extend(1u16.to_le_bytes()); // icon id
        let data_group = 0xA0usize;
        let data_icon = data_group + group.len();
        let section_size = data_icon + icon.len();
        let rva: u32 = 0x1000;
        let raw: u32 = 0x200;
        let mut section = vec![0u8; section_size];
        let dir = |at: u32| 0x8000_0000 | at;
        fn put(section: &mut [u8], at: usize, value: u32) {
            section[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        fn write_dir(section: &mut [u8], at: usize, entries: &[(u32, u32)]) {
            section[at..at + 16].fill(0);
            section[at + 14..at + 16].copy_from_slice(&(entries.len() as u16).to_le_bytes());
            for (index, (id, offset)) in entries.iter().enumerate() {
                let at = at + 16 + index * 8;
                section[at..at + 4].copy_from_slice(&id.to_le_bytes());
                section[at + 4..at + 8].copy_from_slice(&offset.to_le_bytes());
            }
        }
        // Each one-entry directory occupies 24 bytes; data entries are 16 bytes each.
        write_dir(
            &mut section,
            0x00,
            &[(RT_GROUP_ICON, dir(0x20)), (RT_ICON, dir(0x38))],
        );
        write_dir(&mut section, 0x20, &[(1, dir(0x50))]);
        write_dir(&mut section, 0x38, &[(1, dir(0x68))]);
        write_dir(&mut section, 0x50, &[(0x409, 0x80)]);
        write_dir(&mut section, 0x68, &[(0x409, 0x90)]);
        put(&mut section, 0x80, rva + data_group as u32);
        put(&mut section, 0x84, group.len() as u32);
        put(&mut section, 0x90, rva + data_icon as u32);
        put(&mut section, 0x94, icon.len() as u32);
        section[data_group..data_icon].copy_from_slice(&group);
        section[data_icon..].copy_from_slice(&icon);
        // -- headers
        let mut bytes = vec![0u8; raw as usize];
        bytes[0] = b'M';
        bytes[1] = b'Z';
        bytes[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        bytes.resize(0x40, 0);
        bytes.extend(b"PE\0\0");
        bytes.extend(0x014Cu16.to_le_bytes()); // i386
        bytes.extend(1u16.to_le_bytes()); // one section
        bytes.extend([0u8; 12]); // timestamp, symbol table, symbol count
        bytes.extend(0xE0u16.to_le_bytes()); // optional header size
        bytes.extend(0x0102u16.to_le_bytes()); // characteristics
        bytes.extend(0x010Bu16.to_le_bytes()); // PE32 magic
        bytes.extend(vec![0u8; 94]); // remaining standard/windows fields
        bytes.extend(vec![0u8; 16]); // export + import directories
        bytes.extend(rva.to_le_bytes()); // resource rva (directory index 2)
        bytes.extend((section_size as u32).to_le_bytes()); // resource size
        bytes.extend(vec![0u8; 104]); // remaining 13 data directories
        bytes.extend(b".rsrc\0\0\0");
        bytes.extend((section_size as u32).to_le_bytes()); // virtual size
        bytes.extend(rva.to_le_bytes()); // virtual address
        bytes.extend((section_size as u32).to_le_bytes()); // raw size
        bytes.extend(raw.to_le_bytes()); // raw pointer
        bytes.extend(vec![0u8; 16]);
        bytes.resize(raw as usize, 0);
        bytes.extend(section);
        bytes
    }

    #[test]
    fn decodes_dib_icons() {
        let icon = decode_dib(&dib(), 2).unwrap();
        assert_eq!((icon.width, icon.height), (2, 2));
        let px = |x: usize, y: usize| &icon.rgba[(y * 2 + x) * 4..(y * 2 + x) * 4 + 4];
        assert_eq!(px(0, 0), &[255, 0, 0, 255]);
        assert_eq!(px(1, 0), &[0, 255, 0, 255]);
        assert_eq!(px(0, 1), &[255, 255, 255, 255]);
        assert_eq!(px(1, 1), &[0, 0, 255, 0], "AND mask makes it transparent");
        let images = decode_ico(&ico(&dib())).unwrap();
        assert_eq!(images.len(), 1);
        assert_eq!(pick_icon(&images, 32).unwrap().width, 2);
    }

    #[test]
    fn rejects_garbage() {
        assert!(decode_ico(&[0u8; 10]).is_err());
        assert!(decode_ico(&ico(&dib())[..21]).is_err());
        assert!(extract_pe_icon(b"MZ garbage", 0).is_err());
        assert!(decode_dib(&[0u8; 12], 0).is_err());
        assert!(load_icon("/definitely/missing.ico", 0).is_err());
        assert!(decode_dib(&dib()[..20], 2).is_err());
        assert!(decode_dib(&dib(), 2).is_ok());
    }

    #[test]
    fn extracts_icon_from_minimal_pe() {
        let bytes = pe_with_icon();
        let icon = extract_pe_icon(&bytes, 0).unwrap().expect("icon found");
        assert_eq!((icon.width, icon.height), (2, 2));
        assert_eq!(&icon.rgba[0..4], &[255, 0, 0, 255]);
        assert_eq!(icon_score(32, 32), 80);
        assert_eq!(icon_score(16, 4), 30);
    }
}
