//! Generates the Deep Uninstaller icon set procedurally (no external assets).
//!
//! Output (written to the path given as the first CLI argument):
//!   deep-uninstaller.ico  - multi-size Windows icon (16..256 px)
//!   logo-256.png / logo-64.png / logo-32.png - raster logos for the UI and docs
//!
//! Everything is plain `std`: the PNG encoder emits uncompressed (stored) deflate
//! blocks, which keeps the tool dependency-free while remaining fully valid.

use std::fs;
use std::path::Path;
use std::process::ExitCode;

type Rgba = [u8; 4];

fn main() -> ExitCode {
    let Some(out_dir) = std::env::args().nth(1) else {
        eprintln!("usage: icon-gen <output-directory>");
        return ExitCode::from(2);
    };
    let out = Path::new(&out_dir);
    if let Err(error) = fs::create_dir_all(out) {
        eprintln!("cannot create {out_dir:?}: {error}");
        return ExitCode::from(1);
    }

    let sizes = [16usize, 24, 32, 48, 64, 128, 256];
    let pngs: Vec<Vec<u8>> = sizes.iter().map(|&s| render_png(s)).collect();

    let mut ico = Vec::new();
    ico.extend_from_slice(&0u16.to_le_bytes()); // reserved
    ico.extend_from_slice(&1u16.to_le_bytes()); // type: icon
    ico.extend_from_slice(&(sizes.len() as u16).to_le_bytes());
    let mut offset = 6 + 16 * sizes.len() as u32;
    for (png, &size) in pngs.iter().zip(sizes.iter()) {
        ico.push(if size == 256 { 0 } else { size as u8 }); // width (0 = 256)
        ico.push(if size == 256 { 0 } else { size as u8 }); // height
        ico.push(0); // colors in palette
        ico.push(0); // reserved
        ico.extend_from_slice(&1u16.to_le_bytes()); // planes
        ico.extend_from_slice(&32u16.to_le_bytes()); // bits per pixel
        ico.extend_from_slice(&(png.len() as u32).to_le_bytes());
        ico.extend_from_slice(&offset.to_le_bytes());
        offset += png.len() as u32;
    }
    for png in &pngs {
        ico.extend_from_slice(png);
    }
    if let Err(error) = fs::write(out.join("deep-uninstaller.ico"), &ico) {
        eprintln!("cannot write icon: {error}");
        return ExitCode::from(1);
    }
    for (name, size) in [("logo-256.png", 256usize), ("logo-64.png", 64), ("logo-32.png", 32)] {
        if let Err(error) = fs::write(out.join(name), render_png(size)) {
            eprintln!("cannot write {name}: {error}");
            return ExitCode::from(1);
        }
    }
    println!("icons written to {}", out.display());
    ExitCode::SUCCESS
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

/// Filled, anti-aliased raster in RGBA order (row-major, `size * size * 4` bytes).
fn render(size: usize) -> Vec<u8> {
    let simple = size < 32; // drop fine detail where it would only produce noise
    let samples = if size <= 32 { 4 } else { 3 };
    let mut out = Vec::with_capacity(size * size * 4);
    for py in 0..size {
        for px in 0..size {
            // Each subsample is evaluated with a coverage function; the mean
            // of the samples is the anti-aliased coverage.
            let mut acc = [0f32; 4];
            for sy in 0..samples {
                for sx in 0..samples {
                    let x = (px as f32 + (sx as f32 + 0.5) / samples as f32) / size as f32;
                    let y = (py as f32 + (sy as f32 + 0.5) / samples as f32) / size as f32;
                    let c = color_at(x, y, simple);
                    for k in 0..4 {
                        acc[k] += f32::from(c[k]);
                    }
                }
            }
            let n = (samples * samples) as f32;
            for k in 0..4 {
                out.push((acc[k] / n).round().clamp(0.0, 255.0) as u8);
            }
        }
    }
    out
}

/// Background tile: slightly inset rounded square with a teal gradient and a soft
/// top highlight. Returns premultiplied-free RGBA.
fn tile(x: f32, y: f32) -> Rgba {
    let inside = rrect(x, y, 0.02, 0.02, 0.98, 0.98, 0.24);
    if !inside {
        return [0, 0, 0, 0];
    }
    let t = y; // vertical gradient parameter
    let top = [26.0, 134.0, 150.0];
    let bottom = [9.0, 52.0, 74.0];
    let mut c = [0f32; 4];
    for k in 0..3 {
        c[k] = top[k] * (1.0 - t) + bottom[k] * t;
    }
    c[3] = 255.0;
    // Soft highlight in the upper-left corner.
    let d = ((x - 0.25) * 1.2f32).powi(2) + ((y - 0.18) * 1.2f32).powi(2);
    if d < 1.0 {
        let h = (1.0 - d) * 0.16;
        for k in 0..3 {
            c[k] = c[k] * (1.0 - h) + 255.0 * h;
        }
    }
    c.map(|v| v.clamp(0.0, 255.0) as u8)
}

fn over(dst: Rgba, src: [f32; 4]) -> Rgba {
    let a = src[3] / 255.0;
    let mut out = [0u8; 4];
    for k in 0..3 {
        out[k] = (dst[k] as f32 * (1.0 - a) + src[k] * a).round().clamp(0.0, 255.0) as u8;
    }
    out[3] = (dst[3] as f32 * (1.0 - a) + 255.0 * a).round().clamp(0.0, 255.0) as u8;
    out
}

/// Foreground mark: a clean waste bin with two grooves plus a four-point sparkle.
fn color_at(x: f32, y: f32, simple: bool) -> Rgba {
    let bg = tile(x, y);
    let white = |alpha: f32| -> [f32; 4] { [243.0, 247.0, 249.0, 255.0 * alpha] };

    // Bin body with a subtle vertical shading.
    let in_body = rrect(x, y, 0.35, 0.42, 0.65, 0.80, 0.07);
    let in_groove =
        !simple && (rrect(x, y, 0.44, 0.50, 0.47, 0.72, 0.015) || rrect(x, y, 0.53, 0.50, 0.56, 0.72, 0.015));
    let mut fg: Option<[f32; 4]> = None;
    if in_body && !in_groove {
        let shade = 1.0 - 0.10 * ((y - 0.42) / 0.38).clamp(0.0, 1.0);
        fg = Some([243.0 * shade, 247.0 * shade, 249.0 * shade, 255.0]);
    }
    // Lid and handle.
    if rrect(x, y, 0.29, 0.32, 0.71, 0.385, 0.032) {
        fg = Some(white(1.0));
    }
    if rrect(x, y, 0.45, 0.255, 0.55, 0.33, 0.035) {
        fg = Some(white(1.0));
    }
    // Sparkle (skipped on tiny sizes to keep the silhouette readable).
    if !simple && sparkle(x, y, 0.745, 0.20, 0.105) {
        fg = Some([255.0, 214.0, 92.0, 255.0]);
    }
    if let Some(c) = fg {
        return over(bg, c);
    }
    bg
}

fn sparkle(x: f32, y: f32, cx: f32, cy: f32, r: f32) -> bool {
    let dx = ((x - cx) / r).abs();
    let dy = ((y - cy) / r).abs();
    if dx > 1.0 || dy > 1.0 {
        return false;
    }
    dx.sqrt() + dy.sqrt() <= 1.2
}

fn rrect(x: f32, y: f32, x0: f32, y0: f32, x1: f32, y1: f32, r: f32) -> bool {
    let cx = x.clamp(x0 + r, x1 - r);
    let cy = y.clamp(y0 + r, y1 - r);
    (x - cx) * (x - cx) + (y - cy) * (y - cy) <= r * r
}

// ---------------------------------------------------------------------------
// PNG / ICO encoding
// ---------------------------------------------------------------------------

fn render_png(size: usize) -> Vec<u8> {
    let rgba = render(size);
    let mut raw = Vec::with_capacity((size * 4 + 1) * size);
    for row in rgba.chunks(size * 4) {
        raw.push(0); // filter: none
        raw.extend_from_slice(row);
    }
    let mut png = Vec::new();
    png.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]);
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&(size as u32).to_be_bytes());
    ihdr.extend_from_slice(&(size as u32).to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]); // depth, RGBA, deflate, adaptive, no interlace
    chunk(&mut png, *b"IHDR", &ihdr);
    chunk(&mut png, *b"IDAT", &zlib_stored(&raw));
    chunk(&mut png, *b"IEND", &[]);
    png
}

fn chunk(out: &mut Vec<u8>, kind: [u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    let mut crc = Vec::with_capacity(4 + data.len());
    crc.extend_from_slice(&kind);
    crc.extend_from_slice(data);
    out.extend_from_slice(&crc);
    out.extend_from_slice(&crc32(&crc).to_be_bytes());
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 { 0xEDB8_8320 ^ (crc >> 1) } else { crc >> 1 };
        }
    }
    !crc
}

fn adler32(bytes: &[u8]) -> u32 {
    const MOD: u32 = 65521;
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in bytes.chunks(5552) {
        for &x in chunk {
            a = (a + x as u32) % MOD;
            b = (b + a) % MOD;
        }
    }
    (b << 16) | a
}

fn zlib_stored(raw: &[u8]) -> Vec<u8> {
    let mut out = vec![0x78, 0x01]; // zlib header: deflate, no dictionary, fastest
    let total = raw.len();
    let mut offset = 0;
    while offset < total {
        let len = (total - offset).min(65_535);
        let final_block = offset + len == total;
        out.push(if final_block { 1 } else { 0 });
        out.extend_from_slice(&(len as u16).to_le_bytes());
        out.extend_from_slice(&(!(len as u16)).to_le_bytes());
        out.extend_from_slice(&raw[offset..offset + len]);
        offset += len;
    }
    out.extend_from_slice(&adler32(raw).to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn png_header_is_well_formed() {
        let png = render_png(8);
        assert_eq!(&png[1..4], b"PNG");
        assert_eq!(u32::from_be_bytes(png[16..20].try_into().unwrap()), 8);
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(adler32(b"abc"), 0x024D0127);
    }

    #[test]
    fn tile_is_transparent_outside_the_rounded_square() {
        let size = 64;
        let rgba = render(size);
        let px = |x: usize, y: usize| rgba[(y * size + x) * 4 + 3];
        assert_eq!(px(0, 0), 0, "corner is outside the rounded square");
        assert!(px(32, 4) > 200, "centre-top is opaque");
    }
}
