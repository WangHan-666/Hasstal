//! Shared fixtures for the crate's unit tests.
//!
//! The safety policy requires that an item's display path and its path on disk agree
//! (`inspect_filesystem` refuses anything else on Windows). Tests therefore use a
//! temporary tree whose known locations match the display paths on every platform:
//! on Windows the known locations are the tree itself, elsewhere the canonical
//! Windows layout (`C:\...`) is simulated for the policy while the files live in the
//! temporary tree.

use std::path::{Path, PathBuf};

use crate::windows::filesystem::KnownPaths;

pub struct Layout {
    pub dir: tempfile::TempDir,
    pub known: KnownPaths,
}

impl Layout {
    pub fn new() -> Self {
        let dir = tempfile::tempdir().expect("temporary directory");
        let known = if cfg!(windows) {
            KnownPaths::layout_under(dir.path())
        } else {
            KnownPaths::windows_layout()
        };
        Layout { dir, known }
    }

    /// A path inside the temporary tree (relative, `/`-separated).
    pub fn path(&self, relative: &str) -> PathBuf {
        self.dir.path().join(relative)
    }

    /// The display location of a path inside the tree (see the module documentation).
    pub fn display(&self, native: &Path) -> String {
        if cfg!(windows) {
            return native.to_string_lossy().to_string();
        }
        let relative = native
            .strip_prefix(self.dir.path())
            .expect("path inside the layout");
        let mut text = String::from(r"C:\");
        for (index, component) in relative.components().enumerate() {
            if index > 0 {
                text.push('\\');
            }
            text.push_str(&component.as_os_str().to_string_lossy());
        }
        text
    }
}

impl Default for Layout {
    fn default() -> Self {
        Self::new()
    }
}
