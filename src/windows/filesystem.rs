//! File-system helpers shared by every layer: known locations, link-aware metadata,
//! bounded size measurement, and moves/deletions that never follow reparse points.
//!
//! Everything uses `std::fs`. Reparse points (junctions, symlinks) are detected through
//! the Windows file attributes exposed by `std::os::windows::fs::MetadataExt`; on other
//! platforms symlinks are handled analogously so that the core stays testable.

use std::fs::{self, Metadata};
use std::io;
use std::path::{Path, PathBuf};
use std::time::Instant;

use crate::utils::winpath;
use crate::utils::Error;

/// Windows file attribute for reparse points (`FILE_ATTRIBUTE_REPARSE_POINT`).
pub const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

/// Well-known locations used by the scanner, expressed as native paths.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct KnownPaths {
    pub windows_dir: Option<PathBuf>,
    pub program_files: Option<PathBuf>,
    pub program_files_x86: Option<PathBuf>,
    pub program_data: Option<PathBuf>,
    pub app_data_roaming: Option<PathBuf>,
    pub app_data_local: Option<PathBuf>,
    pub app_data_local_low: Option<PathBuf>,
    pub user_profile: Option<PathBuf>,
    pub temp_dir: Option<PathBuf>,
    pub windows_temp: Option<PathBuf>,
    pub start_menu_programs: Option<PathBuf>,
    pub common_start_menu_programs: Option<PathBuf>,
    pub desktop: Option<PathBuf>,
    pub public_desktop: Option<PathBuf>,
}

impl KnownPaths {
    /// Resolve locations from the process environment (Windows conventions).
    pub fn discover() -> Self {
        Self::from_env(&env_path)
    }

    /// Resolve the locations through `read` (an environment lookup). Pure, so the
    /// derivation is testable without touching the process environment.
    pub fn from_env(read: &dyn Fn(&str) -> Option<PathBuf>) -> Self {
        let env = |name: &str| read(name);
        let system_root = env("SystemRoot");
        let profile = env("USERPROFILE");
        let app_data = env("APPDATA");
        let local = env("LOCALAPPDATA");
        let program_data = env("ProgramData");
        // The all-users Start Menu lives below ProgramData; the public desktop below the
        // `Public` profile (`%PUBLIC%`, or `%SystemDrive%\Users\Public` when it is unset).
        // Both are scanned for leftover shortcuts, so they must be known on a real
        // machine and not only in the test layouts.
        let common_start_menu_programs = program_data
            .as_ref()
            .map(|base| base.join(r"Microsoft\Windows\Start Menu\Programs"));
        let public_desktop = env("PUBLIC")
            .or_else(|| {
                // Joined textually: `Path::join` would turn a bare `C:` into the
                // drive-relative `C:Users\Public` on Windows.
                env("SystemDrive").map(|drive| {
                    let drive = drive.to_string_lossy().trim_end_matches('\\').to_string();
                    PathBuf::from(format!(r"{drive}\Users\Public"))
                })
            })
            .map(|base| base.join("Desktop"));
        KnownPaths {
            windows_temp: system_root.as_ref().map(|root| root.join("Temp")),
            windows_dir: system_root,
            program_files: env("ProgramFiles").or_else(|| env("ProgramW6432")),
            program_files_x86: env("ProgramFiles(x86)"),
            program_data,
            start_menu_programs: app_data
                .as_ref()
                .map(|base| base.join(r"Microsoft\Windows\Start Menu\Programs")),
            app_data_roaming: app_data,
            app_data_local: local,
            app_data_local_low: profile.as_ref().map(|base| base.join(r"AppData\LocalLow")),
            desktop: profile.as_ref().map(|base| base.join("Desktop")),
            user_profile: profile,
            temp_dir: env("TEMP").or_else(|| env("TMP")),
            common_start_menu_programs,
            public_desktop,
        }
    }

    /// A layout below `root`, mirroring the Windows structure; used by tests and demos.
    pub fn layout_under(root: &Path) -> Self {
        let path = |relative: &str| Some(root.join(relative));
        KnownPaths {
            windows_dir: path("Windows"),
            windows_temp: path("Windows/Temp"),
            program_files: path("Program Files"),
            program_files_x86: path("Program Files (x86)"),
            program_data: path("ProgramData"),
            app_data_roaming: path("Users/user/AppData/Roaming"),
            app_data_local: path("Users/user/AppData/Local"),
            app_data_local_low: path("Users/user/AppData/LocalLow"),
            user_profile: path("Users/user"),
            temp_dir: path("Users/user/AppData/Local/Temp"),
            start_menu_programs: path(
                "Users/user/AppData/Roaming/Microsoft/Windows/Start Menu/Programs",
            ),
            common_start_menu_programs: path("ProgramData/Microsoft/Windows/Start Menu/Programs"),
            desktop: path("Users/user/Desktop"),
            public_desktop: path("Users/Public/Desktop"),
        }
    }

    /// The canonical Windows layout on drive `C:` for user `user`, independent of the host
    /// (used by tests and by policy evaluation of display paths).
    pub fn windows_layout() -> Self {
        let path = |relative: &str| Some(PathBuf::from(format!(r"C:\{relative}")));
        KnownPaths {
            windows_dir: path("Windows"),
            windows_temp: path(r"Windows\Temp"),
            program_files: path(r"Program Files"),
            program_files_x86: path(r"Program Files (x86)"),
            program_data: path("ProgramData"),
            app_data_roaming: path(r"Users\user\AppData\Roaming"),
            app_data_local: path(r"Users\user\AppData\Local"),
            app_data_local_low: path(r"Users\user\AppData\LocalLow"),
            user_profile: path(r"Users\user"),
            temp_dir: path(r"Users\user\AppData\Local\Temp"),
            start_menu_programs: path(
                r"Users\user\AppData\Roaming\Microsoft\Windows\Start Menu\Programs",
            ),
            common_start_menu_programs: path(r"ProgramData\Microsoft\Windows\Start Menu\Programs"),
            desktop: path(r"Users\user\Desktop"),
            public_desktop: path(r"Users\Public\Desktop"),
        }
    }

    /// Locations that hold application directories, with the maximum scan depth
    /// below them (0 = direct children only).
    pub fn application_roots(&self) -> Vec<(PathBuf, usize)> {
        let mut roots = Vec::new();
        for (location, depth) in [
            (&self.program_files, 1),
            (&self.program_files_x86, 1),
            (&self.program_data, 2),
            (&self.app_data_roaming, 1),
            (&self.app_data_local, 2),
            (&self.app_data_local_low, 1),
            (&self.user_profile, 0),
        ] {
            if let Some(path) = location {
                roots.push((path.clone(), depth));
            }
        }
        roots
    }

    /// Shortcut locations (Start Menu, Desktop) with their maximum scan depth.
    pub fn shortcut_roots(&self) -> Vec<(PathBuf, usize)> {
        let mut roots = Vec::new();
        for path in [&self.start_menu_programs, &self.common_start_menu_programs]
            .into_iter()
            .flatten()
        {
            roots.push((path.clone(), 2));
        }
        for path in [&self.desktop, &self.public_desktop].into_iter().flatten() {
            roots.push((path.clone(), 0));
        }
        roots
    }

    /// All known locations (used for path boundary checks).
    pub fn all(&self) -> Vec<PathBuf> {
        let all = [
            &self.windows_dir,
            &self.program_files,
            &self.program_files_x86,
            &self.program_data,
            &self.app_data_roaming,
            &self.app_data_local,
            &self.app_data_local_low,
            &self.user_profile,
            &self.temp_dir,
            &self.windows_temp,
            &self.start_menu_programs,
            &self.common_start_menu_programs,
            &self.desktop,
            &self.public_desktop,
        ];
        all.iter().filter_map(|path| (*path).clone()).collect()
    }

    /// Display form of a path with the user profile replaced by `%USERPROFILE%`.
    pub fn display(&self, path: &str) -> String {
        if let Some(profile) = &self.user_profile {
            if let Some(rest) =
                winpath::relative_to_preserving_case(path, &profile.to_string_lossy())
            {
                return if rest.is_empty() {
                    "%USERPROFILE%".to_string()
                } else {
                    format!("%USERPROFILE%\\{rest}")
                };
            }
        }
        winpath::normalize(path)
    }
}

fn env_path(name: &str) -> Option<PathBuf> {
    let value = std::env::var_os(name)?;
    if value.is_empty() {
        return None;
    }
    Some(PathBuf::from(value))
}

/// Whether `path` exists and is a link (reparse point / symlink), without following it.
pub fn entry_kind(path: &Path) -> io::Result<EntryKind> {
    let metadata = fs::symlink_metadata(path)?;
    Ok(classify(&metadata))
}

/// Kind of a directory entry, classified without following links.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum EntryKind {
    File,
    Directory,
    /// Symbolic link, junction or any other reparse point.
    Link,
}

/// Classify from metadata obtained with `symlink_metadata`.
pub fn classify(metadata: &Metadata) -> EntryKind {
    if is_link(metadata) {
        EntryKind::Link
    } else if metadata.is_dir() {
        EntryKind::Directory
    } else {
        EntryKind::File
    }
}

/// Whether the metadata describes a reparse point (Windows) or a symlink (Unix).
pub fn is_link(metadata: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        metadata.file_type().is_symlink()
    }
}

/// Whether a directory contains (or is) a link; used before operations that must not
/// cross reparse points. Returns the first offending path.
pub fn find_link_within(path: &Path) -> io::Result<Option<PathBuf>> {
    let metadata = fs::symlink_metadata(path)?;
    if is_link(&metadata) {
        return Ok(Some(path.to_path_buf()));
    }
    if !metadata.is_dir() {
        return Ok(None);
    }
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let kind = entry_kind(&entry.path())?;
        match kind {
            EntryKind::Link => return Ok(Some(entry.path())),
            EntryKind::Directory => {
                if let Some(link) = find_link_within(&entry.path())? {
                    return Ok(Some(link));
                }
            }
            EntryKind::File => {}
        }
    }
    Ok(None)
}

/// Limits applied to recursive size computations so that huge trees cannot stall a scan.
#[derive(Debug, Clone)]
pub struct SizeLimits {
    pub max_files: u64,
    pub deadline: Option<Instant>,
}

impl Default for SizeLimits {
    fn default() -> Self {
        SizeLimits {
            max_files: 150_000,
            deadline: Some(Instant::now() + std::time::Duration::from_secs(20)),
        }
    }
}

/// Size of a file or of a directory tree (recursive, never following links).
/// Returns `(bytes, complete)` where `complete` is `false` when a limit was reached.
pub fn measure(path: &Path, limits: &SizeLimits) -> (u64, bool) {
    let mut budget = limits.max_files;
    let mut total = 0u64;
    let complete = measure_inner(path, limits, &mut budget, &mut total).unwrap_or(true);
    (total, complete)
}

fn measure_inner(
    path: &Path,
    limits: &SizeLimits,
    budget: &mut u64,
    total: &mut u64,
) -> io::Result<bool> {
    if *budget == 0 {
        return Ok(false);
    }
    if let Some(deadline) = limits.deadline {
        if Instant::now() >= deadline {
            return Ok(false);
        }
    }
    let metadata = fs::symlink_metadata(path)?;
    // Links are checked first: on Windows a junction reports `is_dir() == true`, so the
    // directory test alone would recurse into the target. Links contribute nothing and
    // their target is never measured.
    if is_link(&metadata) || !metadata.is_dir() {
        *total += if is_link(&metadata) {
            0
        } else {
            metadata.len()
        };
        *budget -= 1;
        return Ok(true);
    }
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        if !measure_inner(&entry.path(), limits, budget, total)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Number of files and directories inside a tree (links are not followed).
pub fn count_entries(path: &Path) -> (u64, u64) {
    let mut files = 0u64;
    let mut dirs = 0u64;
    let mut stack = vec![path.to_path_buf()];
    let mut visited = 0u64;
    while let Some(current) = stack.pop() {
        visited += 1;
        if visited > 200_000 {
            break;
        }
        let Ok(metadata) = fs::symlink_metadata(&current) else {
            continue;
        };
        if is_link(&metadata) || !metadata.is_dir() {
            files += 1;
            continue;
        }
        dirs += 1;
        let Ok(entries) = fs::read_dir(&current) else {
            continue;
        };
        for entry in entries.flatten() {
            stack.push(entry.path());
        }
    }
    (files, dirs.saturating_sub(1))
}

/// Move `source` to `target`. On the same volume this is a rename; across volumes the
/// tree is copied (links inside are refused) and the original deleted afterwards.
pub fn move_no_follow(source: &Path, target: &Path) -> io::Result<()> {
    move_no_follow_with(source, target, || Ok(()))
}

/// Like [`move_no_follow`]. `on_copied` runs only in the cross-volume case, after the copy
/// is complete and before the original is removed. A caller that records the move (the
/// quarantine manifest) can do so there, so that an original that cannot be removed
/// completely never leaves an unrecorded copy behind.
pub fn move_no_follow_with(
    source: &Path,
    target: &Path,
    on_copied: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    match fs::rename(source, target) {
        Ok(()) => return Ok(()),
        Err(error) if is_cross_device(&error) => {}
        Err(error) => return Err(error),
    }
    let source_key = winpath::key(&source.to_string_lossy());
    let target_key = winpath::key(&target.to_string_lossy());
    if winpath::is_within(&target_key, &source_key) {
        return Err(io::Error::other(Error::InvalidPath(
            "target is located inside the source".to_string(),
        )));
    }
    copy_tree_no_follow(source, target)?;
    on_copied()?;
    delete_tree_no_follow(source)
}

/// Whether a failed rename was refused because source and target live on different
/// volumes. The standard library maps this to [`io::ErrorKind::CrossesDevices`]; the raw
/// codes are kept as a fallback because they differ per platform (`ERROR_NOT_SAME_DEVICE`
/// is 17 on Windows, whereas 17 is `EEXIST` on Unix and `EXDEV` is 18).
fn is_cross_device(error: &io::Error) -> bool {
    let raw_code = if cfg!(windows) { 17 } else { 18 };
    error.kind() == io::ErrorKind::CrossesDevices || error.raw_os_error() == Some(raw_code)
}

/// Copy a file tree without following links. Links inside the tree are refused, because
/// recreating them reliably on another volume is not guaranteed. On failure the partial
/// copy is removed again.
pub fn copy_tree_no_follow(source: &Path, target: &Path) -> io::Result<()> {
    let existed_before = target.symlink_metadata().is_ok();
    if let Err(error) = copy_inner(source, target) {
        if !existed_before {
            let _ = delete_tree_no_follow(target);
        }
        return Err(error);
    }
    Ok(())
}

fn copy_inner(source: &Path, target: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(source)?;
    if is_link(&metadata) {
        return Err(io::Error::other(Error::Unsupported(format!(
            "\"{}\" is a reparse point and cannot be copied",
            redact(source)
        ))));
    }
    if !metadata.is_dir() {
        fs::copy(source, target)?;
        return Ok(());
    }
    fs::create_dir_all(target)?;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        copy_inner(&entry.path(), &target.join(entry.file_name()))?;
    }
    Ok(())
}

/// Delete a file or a directory tree. Links are deleted as links (never followed).
pub fn delete_tree_no_follow(path: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if is_link(&metadata) {
        return remove_link(path, &metadata);
    }
    if !metadata.is_dir() {
        return remove_regular_file(path, &metadata);
    }
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        delete_tree_no_follow(&entry.path())?;
    }
    fs::remove_dir(path)
}

/// Remove a regular file. Windows refuses to delete a file that carries the read-only
/// attribute ("Access denied"), and many installers ship such files; without this step a
/// permanent deletion (or a cross-volume move) stops half-way through a tree. The
/// attribute is cleared on the file itself only, and the removal is retried once.
fn remove_regular_file(path: &Path, metadata: &Metadata) -> io::Result<()> {
    let error = match fs::remove_file(path) {
        Ok(()) => return Ok(()),
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => error,
        Err(error) => return Err(error),
    };
    if !metadata.permissions().readonly() {
        return Err(error);
    }
    #[allow(clippy::permissions_set_readonly_false)]
    {
        let mut permissions = metadata.permissions();
        permissions.set_readonly(false);
        fs::set_permissions(path, permissions)?;
    }
    fs::remove_file(path)
}

fn remove_link(path: &Path, metadata: &Metadata) -> io::Result<()> {
    #[cfg(not(windows))]
    {
        let _ = metadata;
        fs::remove_file(path)
    }
    #[cfg(windows)]
    {
        // A readonly flag makes Windows refuse the deletion with "Access denied":
        // clear it first (on the reparse point itself, never on its target).
        // `set_readonly(false)` clears `FILE_ATTRIBUTE_READONLY` on Windows; it is
        // a no-op only on Unix, where this branch does not compile anyway.
        if metadata.permissions().readonly() {
            #[allow(clippy::permissions_set_readonly_false)]
            {
                let mut permissions = metadata.permissions();
                permissions.set_readonly(false);
                let _ = fs::set_permissions(path, permissions);
            }
        }
        // std's `is_dir()` reports false for every reparse point, so the kind cannot
        // select the deletion call. Both calls delete the link itself and never follow
        // it: a junction (or directory symlink) is removed with `RemoveDirectoryW`, a
        // file symlink with `DeleteFileW`; the other call fails harmlessly for that
        // kind, so both are tried and both errors are reported when both refuse.
        let dir_error = match fs::remove_dir(path) {
            Ok(()) => return Ok(()),
            Err(error) => error,
        };
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(file_error) => Err(std::io::Error::other(format!(
                "cannot delete the reparse point \"{}\": RemoveDirectory: {dir_error}; DeleteFile: {file_error}",
                path.display()
            ))),
        }
    }
}

/// Redact a path for logs (keeps the raw path when no profile is known).
fn redact(path: &Path) -> String {
    path.to_string_lossy().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    #[test]
    fn layout_under_root_has_all_locations() {
        let paths = KnownPaths::layout_under(Path::new("/base"));
        assert_eq!(
            paths.program_files.as_deref(),
            Some(Path::new("/base/Program Files"))
        );
        assert_eq!(paths.application_roots().len(), 7);
        assert_eq!(paths.shortcut_roots().len(), 4);
        assert_eq!(paths.all().len(), 14);
        assert_eq!(
            paths.display("/base/Users/user/AppData/x"),
            r"%USERPROFILE%\AppData\x"
        );
        assert_eq!(paths.display("/base/Windows"), "/base/Windows");
    }

    fn key(path: Option<&Path>) -> String {
        path.map(|p| winpath::key(&p.to_string_lossy()))
            .unwrap_or_default()
    }

    /// A real machine must know the all-users Start Menu and the public desktop: both are
    /// scanned for leftover shortcuts and treated as elevation-requiring locations.
    #[test]
    fn discovered_layout_includes_all_users_locations() {
        let vars = |name: &str| {
            let value = match name {
                "SystemRoot" => r"C:\Windows",
                "SystemDrive" => "C:",
                "USERPROFILE" => r"C:\Users\alice",
                "APPDATA" => r"C:\Users\alice\AppData\Roaming",
                "LOCALAPPDATA" => r"C:\Users\alice\AppData\Local",
                "ProgramData" => r"C:\ProgramData",
                "ProgramFiles" => r"C:\Program Files",
                "ProgramFiles(x86)" => r"C:\Program Files (x86)",
                "TEMP" => r"C:\Users\alice\AppData\Local\Temp",
                _ => return None,
            };
            Some(PathBuf::from(value))
        };
        let known = KnownPaths::from_env(&vars);
        assert_eq!(
            key(known.common_start_menu_programs.as_deref()),
            "c:/programdata/microsoft/windows/start menu/programs",
            "derived from ProgramData"
        );
        assert_eq!(
            key(known.public_desktop.as_deref()),
            "c:/users/public/desktop",
            "falls back to <SystemDrive>\\Users\\Public when %PUBLIC% is unset"
        );
        assert_eq!(
            known.shortcut_roots().len(),
            4,
            "both Start Menus and both desktops are scanned"
        );
        let with_public = |name: &str| {
            (name == "PUBLIC")
                .then(|| PathBuf::from(r"D:\Users\Public"))
                .or_else(|| vars(name))
        };
        let known = KnownPaths::from_env(&with_public);
        assert_eq!(
            key(known.public_desktop.as_deref()),
            "d:/users/public/desktop"
        );
    }

    #[test]
    fn measures_and_moves_without_following_links() {
        let dir = temp();
        let root = dir.path();
        fs::create_dir_all(root.join("App/sub")).unwrap();
        fs::write(root.join("App/one.bin"), vec![0u8; 1000]).unwrap();
        fs::write(root.join("App/sub/two.bin"), vec![0u8; 500]).unwrap();
        fs::create_dir_all(root.join("Outside")).unwrap();
        fs::write(root.join("Outside/important.txt"), "keep").unwrap();
        let link = root.join("App/link");
        let linked = crate::utils::create_symlink(&root.join("Outside"), &link).is_ok()
            && entry_kind(&link)
                .map(|kind| kind == EntryKind::Link)
                .unwrap_or(false);
        if !linked {
            eprintln!("links cannot be created on this machine; link-specific checks skipped");
        }

        // Sizes: the tree is measured; a link contributes nothing and its target is
        // never followed (with or without a link the tree itself is 1500 bytes).
        let (bytes, complete) = measure(&root.join("App"), &SizeLimits::default());
        assert!(complete);
        assert_eq!(
            bytes, 1500,
            "the tree itself is 1500 bytes and a link (created: {linked}) must not pull in its target"
        );
        let (bytes, complete) = measure(
            &root.join("App"),
            &SizeLimits {
                max_files: 1,
                deadline: None,
            },
        );
        assert!(!complete, "budget exhausted");
        assert!(
            bytes < 1500,
            "measurement stopped at the budget (got {bytes})"
        );

        if linked {
            assert_eq!(entry_kind(&link).unwrap(), EntryKind::Link);
            assert!(find_link_within(&root.join("App")).unwrap().is_some());
        }
        assert!(find_link_within(&root.join("Outside")).unwrap().is_none());

        fs::create_dir_all(root.join("q")).unwrap();
        move_no_follow(&root.join("Outside"), &root.join("q/Outside")).unwrap();
        assert!(root.join("q/Outside/important.txt").exists());
        assert!(!root.join("Outside").exists());

        if linked {
            // Even a dangling link (its target has just been moved away) stays a link.
            assert!(
                copy_tree_no_follow(&link, &root.join("x")).is_err(),
                "links cannot be copied"
            );
            assert!(
                copy_tree_no_follow(&root.join("App"), &root.join("copy")).is_err(),
                "trees containing links cannot be copied"
            );
            assert!(!root.join("copy").exists(), "partial copy is cleaned up");
        } else {
            copy_tree_no_follow(&root.join("App"), &root.join("copy")).unwrap();
            assert!(root.join("copy/one.bin").exists());
            fs::remove_dir_all(root.join("copy")).unwrap();
        }

        // Deleting the tree removes the link itself, not its target.
        delete_tree_no_follow(&root.join("App")).unwrap();
        assert!(!link.try_exists().unwrap());
        assert!(root.join("q/Outside/important.txt").exists());
    }

    #[cfg(windows)]
    #[test]
    fn junction_is_not_followed() {
        let dir = temp();
        let root = dir.path();
        let target = root.join("target");
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("keep.txt"), "keep").unwrap();
        let junction = root.join("junction");
        if let Err(error) = crate::utils::create_junction(&target, &junction) {
            eprintln!(
                "junctions cannot be created on this machine; junction checks skipped: {error}"
            );
            return;
        }
        assert_eq!(
            entry_kind(&junction).unwrap(),
            EntryKind::Link,
            "a junction is a reparse point"
        );
        assert!(find_link_within(root).unwrap().is_some());
        delete_tree_no_follow(&junction).unwrap();
        assert!(!junction.exists());
        assert!(
            target.join("keep.txt").exists(),
            "junction target is untouched"
        );
    }

    /// A cross-volume move (quarantine on `C:`, application on `D:`) cannot be a rename:
    /// the tree is copied and the original deleted afterwards. A second file system is
    /// needed to exercise that path; `/dev/shm` (tmpfs) provides one on Linux hosts, and
    /// the test is skipped wherever the two directories share a file system.
    #[cfg(target_os = "linux")]
    #[test]
    fn moves_across_file_systems_by_copying() {
        use std::os::unix::fs::MetadataExt;

        let dir = temp();
        let target_root = dir.path().join("quarantine");
        fs::create_dir_all(&target_root).unwrap();
        let Ok(other) = tempfile::tempdir_in("/dev/shm") else {
            eprintln!("/dev/shm is not available; cross-volume move check skipped");
            return;
        };
        let source = other.path().join("App");
        fs::create_dir_all(source.join("sub")).unwrap();
        fs::write(source.join("one.bin"), vec![7u8; 4096]).unwrap();
        fs::write(source.join("sub/two.bin"), vec![9u8; 512]).unwrap();
        let device = |path: &Path| fs::metadata(path).map(|m| m.dev());
        if matches!(
            (device(&source), device(&target_root)),
            (Ok(a), Ok(b)) if a == b
        ) {
            eprintln!(
                "the temporary directories share a file system; cross-volume move check skipped"
            );
            return;
        }
        let target = target_root.join("App");
        move_no_follow(&source, &target).expect("cross-volume move copies, then deletes");
        assert_eq!(fs::read(target.join("one.bin")).unwrap(), vec![7u8; 4096]);
        assert_eq!(
            fs::read(target.join("sub/two.bin")).unwrap(),
            vec![9u8; 512]
        );
        assert!(
            !source.exists(),
            "the original is removed once the copy is complete"
        );
    }

    /// Only Windows refuses to delete read-only files, so only the Windows CI exercises
    /// the attribute clearing (on Unix the removal succeeds on the first attempt).
    #[cfg(windows)]
    #[test]
    fn deletes_read_only_files_after_clearing_the_attribute() {
        let dir = temp();
        let tree = dir.path().join("App");
        fs::create_dir_all(&tree).unwrap();
        let file = tree.join("read-only.ini");
        fs::write(&file, "settings").unwrap();
        let mut permissions = fs::metadata(&file).unwrap().permissions();
        permissions.set_readonly(true);
        fs::set_permissions(&file, permissions).unwrap();
        assert!(
            fs::metadata(&file).unwrap().permissions().readonly(),
            "the fixture is read-only"
        );
        delete_tree_no_follow(&tree).expect("a read-only file must not stop the deletion");
        assert!(!tree.exists());
    }

    #[test]
    fn counts_entries() {
        let dir = temp();
        let root = dir.path();
        fs::create_dir_all(root.join("d/sub")).unwrap();
        fs::write(root.join("d/a.txt"), "x").unwrap();
        fs::write(root.join("d/sub/b.txt"), "x").unwrap();
        assert_eq!(count_entries(&root.join("d")), (2, 1));
    }
}
