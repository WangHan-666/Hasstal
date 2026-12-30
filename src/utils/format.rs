//! Human-readable formatting helpers and timestamp utilities.

use chrono::{DateTime, Local, NaiveDate, Utc};

/// Format a byte count using binary units (`812 B`, `1.24 GB`).
pub fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 7] = ["B", "KB", "MB", "GB", "TB", "PB", "EB"];
    if bytes == 0 {
        return "0 B".to_string();
    }
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.2} {}", UNITS[unit])
    }
}

/// Format a byte count compactly (`1.2 GB`, `812 KB`), with a single decimal.
pub fn human_size_compact(bytes: u64) -> String {
    const UNITS: [&str; 7] = ["B", "KB", "MB", "GB", "TB", "PB", "EB"];
    if bytes == 0 {
        return "0 B".to_string();
    }
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Format a millisecond duration (`350 ms`, `2m 14s`, `1h 03m`).
pub fn human_duration_ms(ms: u64) -> String {
    human_duration(std::time::Duration::from_millis(ms))
}

/// Format a duration.
pub fn human_duration(duration: std::time::Duration) -> String {
    let secs = duration.as_secs();
    let millis = duration.subsec_millis();
    if secs == 0 {
        return format!("{millis} ms");
    }
    if secs < 60 {
        return if millis >= 500 {
            format!("{} s", secs + 1)
        } else {
            format!("{secs} s")
        };
    }
    let (h, m) = (secs / 3600, (secs % 3600) / 60);
    if h > 0 {
        format!("{h}h {m:02}m")
    } else {
        format!("{m}m {:02}s", secs % 60)
    }
}

/// Current UTC time in RFC 3339 form (second precision); used for all persisted timestamps.
pub fn now_iso() -> String {
    Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// Current local time, compact (`2026-12-31 14:05:09`).
pub fn now_local_compact() -> String {
    Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

/// Parse an RFC 3339 timestamp.
pub fn parse_iso(value: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value)
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}

/// Render a persisted timestamp in local time; falls back to the raw string.
pub fn display_timestamp(value: &str) -> String {
    let naive = DateTime::parse_from_rfc3339(value).map(|dt| {
        dt.with_timezone(&Local)
            .format("%Y-%m-%d %H:%M")
            .to_string()
    });
    match naive {
        Ok(text) if !text.is_empty() => text,
        _ => value.to_string(),
    }
}

/// Convert an `YYYYMMDD` registry install date into `YYYY-MM-DD`; returns `None` when invalid.
pub fn normalize_install_date(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.len() == 8 && raw.bytes().all(|b| b.is_ascii_digit()) {
        return NaiveDate::parse_from_str(raw, "%Y%m%d")
            .ok()
            .map(|d| d.format("%Y-%m-%d").to_string());
    }
    // Some installers write ISO-like dates already; accept them when they parse.
    NaiveDate::parse_from_str(raw, "%Y-%m-%d")
        .ok()
        .map(|d| d.format("%Y-%m-%d").to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_and_durations() {
        assert_eq!(human_size(0), "0 B");
        assert_eq!(human_size(512), "512 B");
        assert_eq!(human_size(2048), "2.00 KB");
        assert_eq!(human_size(3 * 1024 * 1024 * 1024), "3.00 GB");
        assert_eq!(human_size_compact(3 * 1024 * 1024 * 1024), "3.0 GB");
        assert_eq!(human_size_compact(1_510_000), "1.4 MB");
        assert_eq!(human_duration_ms(350), "350 ms");
        assert_eq!(human_duration_ms(2_400), "2 s");
        assert_eq!(human_duration_ms(59_900), "60 s");
        assert_eq!(human_duration_ms(134_000), "2m 14s");
        assert_eq!(human_duration_ms(3_780_000), "1h 03m");
    }

    #[test]
    fn timestamps() {
        assert_eq!(
            normalize_install_date("20240312").as_deref(),
            Some("2024-03-12")
        );
        assert_eq!(
            normalize_install_date("2024-03-12").as_deref(),
            Some("2024-03-12")
        );
        assert_eq!(
            normalize_install_date("20240230"),
            None,
            "invalid calendar date"
        );
        assert_eq!(normalize_install_date("1203"), None);
        assert_eq!(normalize_install_date(""), None);
        let iso = now_iso();
        assert!(parse_iso(&iso).is_some(), "{iso}");
        assert!(display_timestamp("2026-12-31T10:00:00Z").starts_with("2026"));
        assert_eq!(display_timestamp("garbage"), "garbage");
    }
}
