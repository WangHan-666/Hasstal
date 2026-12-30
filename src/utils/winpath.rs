//! String-level helpers for Windows path and registry-path semantics.
//!
//! The core must reason about Windows paths even when it is compiled and tested on
//! another operating system, so these helpers never rely on `std::path` semantics
//! of the host. They are purely textual, case-insensitive and separator-agnostic
//! (`\` and `/` are treated alike), which mirrors how Windows resolves names.
//!
//! A *path key* is the canonical comparison form produced by [`key`]: lower-case,
//! forward slashes, no trailing separator (except for a drive root), duplicate
//! separators collapsed and the `\\?\` long-path prefix removed.

/// Maximum path length accepted by the validators.
pub const MAX_PATH_LENGTH: usize = 32_767;
/// Maximum length of a single registry key name component.
pub const MAX_KEY_COMPONENT_LENGTH: usize = 255;

#[inline]
fn is_separator(byte: u8) -> bool {
    byte == b'\\' || byte == b'/'
}

/// Canonical comparison key for a path. See the module documentation.
pub fn key(path: &str) -> String {
    normalize(path).to_lowercase()
}

/// Normalize separators, duplicate separators, the long-path prefix and trailing
/// separators while preserving the original casing.
pub fn normalize(path: &str) -> String {
    let mut path = path.trim();
    if let Some(unc) = path.strip_prefix(r"\\?\UNC\") {
        return normalize(&format!("//{unc}"));
    }
    if let Some(stripped) = path.strip_prefix(r"\\?\") {
        path = stripped;
    }
    let bytes = path.as_bytes();
    let unc = bytes.first().is_some_and(|b| is_separator(*b))
        && bytes.get(1).is_some_and(|b| is_separator(*b));
    let scanned = if unc { &path[2..] } else { path };
    let mut out = String::with_capacity(path.len() + 2);
    if unc {
        out.push_str("//");
    }
    let mut previous_separator = false;
    for ch in scanned.chars() {
        if ch == '\\' || ch == '/' {
            if previous_separator {
                continue;
            }
            previous_separator = true;
            out.push('/');
        } else {
            previous_separator = false;
            out.push(ch);
        }
    }
    // Drive roots keep their separator ("C:/"); everything else is trimmed.
    let bytes = out.as_bytes();
    let drive_root = bytes.len() == 3 && bytes[1] == b':';
    if !drive_root {
        while out.len() > 1 && out.ends_with('/') {
            out.pop();
        }
    }
    out
}

/// Whether the path denotes a filesystem root (`C:/`, `//server/share`).
pub fn is_root(path: &str) -> bool {
    let normalized = normalize(path);
    let b = normalized.as_bytes();
    if b.len() == 3 && b[1] == b':' {
        return true;
    }
    if b.len() > 4 && is_separator(b[0]) && is_separator(b[1]) {
        // "//server/share": exactly one separator after the leading pair.
        return b[2..].iter().filter(|&&c| is_separator(c)).count() == 1;
    }
    false
}

/// Whether `path` is absolute: drive-qualified (`C:\...`) or UNC (`\\server\share\...`).
pub fn is_absolute(path: &str) -> bool {
    let normalized = normalize(path);
    let b = normalized.as_bytes();
    if b.len() >= 3 && b[1] == b':' && b[0].is_ascii_alphabetic() && is_separator(b[2]) {
        return true;
    }
    b.len() > 4
        && is_separator(b[0])
        && is_separator(b[1])
        && !matches!(b[2], b'?' | b'.')
        && b[2..].iter().any(|&c| is_separator(c))
}

/// True when any component is `..` (a traversal attempt).
pub fn has_traversal(path: &str) -> bool {
    path.split(['\\', '/']).any(|component| component == "..")
}

/// True when the path contains wildcard characters.
pub fn has_wildcards(path: &str) -> bool {
    path.contains('*') || path.contains('?')
}

/// Whether `path` contains characters that are invalid in Windows path names.
pub fn has_invalid_chars(path: &str) -> bool {
    let bytes = path.as_bytes();
    let valid_drive_colon = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    for (index, ch) in path.char_indices() {
        if ch.is_control() || matches!(ch, '<' | '>' | '|' | '"') {
            return true;
        }
        // A colon is only valid right after the drive letter; another one denotes an
        // alternate data stream (`file.txt:stream`), which is never accepted.
        if ch == ':' && !(valid_drive_colon && index == 1) {
            return true;
        }
    }
    false
}

/// Final component of a path (`C:\a\b.txt` -> `b.txt`, `C:\a\b\` -> `b`).
pub fn file_name(path: &str) -> &str {
    let trimmed = path.trim_end_matches(['\\', '/']);
    match trimmed.rfind(['\\', '/']) {
        Some(index) => &trimmed[index + 1..],
        None => trimmed,
    }
}

/// Parent of a path (`C:\a\b` -> `C:\a`, `C:\a` -> `C:\`); `None` for a root or
/// single component.
pub fn parent(path: &str) -> Option<String> {
    let trimmed = path.trim_end_matches(['\\', '/']);
    let index = trimmed.rfind(['\\', '/'])?;
    if index <= 1 {
        return None;
    }
    let parent = &trimmed[..index];
    Some(if parent.ends_with(':') {
        format!("{parent}\\")
    } else {
        parent.to_string()
    })
}

/// Number of path components (`C:\a\b` -> 3; a drive root counts as 1).
pub fn depth(path: &str) -> usize {
    normalize(path)
        .trim_matches('/')
        .split('/')
        .filter(|c| !c.is_empty())
        .count()
}

/// Extension of the final component (lower-cased, without the dot).
pub fn extension(path: &str) -> Option<String> {
    let name = file_name(path);
    let dot = name.rfind('.')?;
    Some(name[dot + 1..].to_lowercase())
}

/// Whether `child` is `parent` itself or located inside `parent` (component-aware).
pub fn is_within(child: &str, parent: &str) -> bool {
    relative_to(child, parent).is_some()
}

/// Relative part of `child` under `parent`, if `child` is within `parent`.
pub fn relative_to(child: &str, parent: &str) -> Option<String> {
    let child = key(child);
    let parent = key(parent);
    if child == parent {
        return Some(String::new());
    }
    let prefix = if parent.ends_with('/') {
        parent
    } else {
        format!("{parent}/")
    };
    let rest = child.strip_prefix(&prefix)?;
    Some(rest.trim_matches('/').to_string())
}

/// Join components with a backslash, skipping empty ones and trimming separators.
pub fn join(parts: &[&str]) -> String {
    parts
        .iter()
        .filter(|part| !part.is_empty())
        .map(|part| part.trim_matches(['\\', '/']))
        .collect::<Vec<_>>()
        .join("\\")
}

/// A relative path built from components that is safe to use below a quarantine
/// root: every component must be a plain name, never empty, `.` or `..`.
pub fn safe_relative(components: &[&str]) -> Option<String> {
    if components.is_empty() {
        return None;
    }
    let mut out = String::new();
    for component in components {
        if component.is_empty()
            || matches!(*component, "." | "..")
            || component.contains(['\\', '/'])
        {
            return None;
        }
        if !out.is_empty() {
            out.push('/');
        }
        out.push_str(component);
    }
    Some(out)
}

/// Like [`relative_to`] but preserving the original casing of `child`, with forward
/// slashes replaced by backslashes (used to build display paths).
pub fn relative_to_preserving_case(child: &str, parent: &str) -> Option<String> {
    let normalized = normalize(child);
    let prefix = normalize(parent).to_lowercase();
    let lower = normalized.to_lowercase();
    let rest = if lower == prefix {
        String::new()
    } else if prefix.ends_with('/') {
        lower.strip_prefix(&prefix)?.to_string()
    } else {
        lower.strip_prefix(&format!("{prefix}/"))?.to_string()
    };
    Some(if rest.is_empty() {
        String::new()
    } else {
        normalized[normalized.len() - rest.len()..].replace('/', "\\")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_keys_and_roots() {
        assert_eq!(normalize(r"C:\Program Files\App\"), "C:/Program Files/App");
        assert_eq!(normalize(r"\\?\C:\data\x"), "C:/data/x");
        assert_eq!(normalize(r"\\?\UNC\server\share\x"), "//server/share/x");
        assert_eq!(normalize("C://a//b/"), "C:/a/b");
        assert_eq!(normalize(r"C:\"), "C:/");
        assert_eq!(normalize("//server/share"), "//server/share");
        assert_eq!(normalize("//server/share/"), "//server/share");
        assert_eq!(normalize("//server/share/dir/"), "//server/share/dir");
        assert!(
            is_root("C:/")
                && is_root("C:\\")
                && is_root("//server/share")
                && is_root("//server/share/")
        );
        assert!(!is_root("C:/a") && !is_root("C:") && !is_root("//server/share/dir"));
        assert_eq!(key(r"c:\PROGRAM files\App"), "c:/program files/app");
    }

    #[test]
    fn absolute_detection_and_traversal() {
        assert!(is_absolute(r"C:\x"));
        assert!(is_absolute(r"\\server\share\x"));
        assert!(is_absolute("//server/share/x"));
        assert!(is_absolute(r"\\?\C:\x"), "long-path prefix is accepted");
        assert!(!is_absolute(r"\x"));
        assert!(!is_absolute("C:x"));
        assert!(!is_absolute(r"\\.\PhysicalDrive0"));
        assert!(has_traversal(r"C:\a\..\b"));
        assert!(has_traversal(r"C:\a\b/.."));
        assert!(!has_traversal(r"C:\a..b"));
        assert!(has_wildcards(r"C:\a\*"));
        assert!(has_wildcards("a?.txt"));
        assert!(has_invalid_chars("C:\\a<b>|c"));
        assert!(has_invalid_chars("file.txt:stream"));
        assert!(has_invalid_chars("C:\\a\u{1}"));
        assert!(!has_invalid_chars(r"C:\Program Files (x86)\App"));
    }

    #[test]
    fn components_and_containment() {
        assert_eq!(file_name(r"C:\a\b.txt"), "b.txt");
        assert_eq!(file_name(r"C:\a\b\"), "b");
        assert_eq!(parent(r"C:\a\b").as_deref(), Some(r"C:\a"));
        assert_eq!(parent(r"C:\a\").as_deref(), Some("C:\\"));
        assert_eq!(parent("C:\\"), None);
        assert_eq!(depth(r"C:\a\b\"), 3);
        assert_eq!(depth("C:/"), 1);
        assert_eq!(extension(r"C:\a\b.TXT").as_deref(), Some("txt"));
        assert_eq!(extension("noext"), None);
        assert!(is_within(
            r"c:\Program Files\App\x.dll",
            r"C:\Program Files\App"
        ));
        assert!(is_within(r"C:\Program Files\App", r"C:\Program Files\App"));
        assert!(!is_within(
            r"C:\Program Files\Apps\x",
            r"C:\Program Files\App"
        ));
        assert!(!is_within(
            r"C:\Program Files\App",
            r"C:\Program Files\App\x"
        ));
        assert_eq!(
            relative_to(r"C:\App\x\y", r"C:\App\").as_deref(),
            Some("x/y")
        );
        assert_eq!(relative_to(r"C:\Other", r"C:\App"), None);
        assert_eq!(relative_to("D:\\x", "C:/"), None);
        assert_eq!(relative_to("C:\\x", "C:/").as_deref(), Some("x"));
    }

    #[test]
    fn join_and_safe_relative() {
        assert_eq!(join(&[r"C:\a\", "b", ""]), r"C:\a\b");
        assert_eq!(
            safe_relative(&["C:", "Program Files", "App"]).as_deref(),
            Some("C:/Program Files/App")
        );
        assert_eq!(safe_relative(&["a", ".."]), None);
        assert_eq!(safe_relative(&["a/b"]), None);
        assert_eq!(safe_relative(&[]), None);
    }
}
