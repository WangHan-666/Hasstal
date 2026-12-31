//! Quarantine: reversible removal of files, folders and registry data.
//!
//! Layout below the quarantine root:
//!
//! ```text
//! objects/<session-id>/<drive>/<original path>   moved files and folders
//! sessions/<session-id>/manifest.json             what was moved, where it came from
//! sessions/<session-id>/registry/<n>.json|reg    registry backups (machine + regedit)
//! ```
//!
//! Guarantees (and non-guarantees, stated honestly):
//!
//! * the original location is recorded with every entry and restore puts it back exactly
//!   there; a restore never overwrites an existing file;
//! * reparse points are never followed; on cross-volume moves trees are copied without
//!   links and a partial copy is removed again;
//! * the manifest is rewritten after every entry, so a crash leaves a consistent state;
//! * quarantine and restore are *not* transactional: a failure half-way is reported
//!   with what happened, not rolled back.

use std::path::{Component, Path, PathBuf};

use crate::models::history::OperationStatus;
use crate::models::quarantine::{
    ComponentBackup, QuarantineEntry, QuarantineEntryKind, QuarantineManifest, QuarantineSession,
    QuarantineStatus, RegistryBackup,
};
use crate::utils::format::now_iso;
use crate::utils::winpath;
use crate::utils::{Error, Result};
use crate::windows::filesystem;
use crate::windows::registry::Registry;

/// A quarantine directory.
#[derive(Debug, Clone)]
pub struct Quarantine {
    root: PathBuf,
}

/// Base name of the `index`-th registry backup of a session (`<n>_<key name>`).
fn registry_backup_base(index: usize, key_path: &str) -> String {
    let safe_name = winpath::file_name(&key_path.replace('\\', "/"))
        .replace(['\\', '/', ':', '*', '?', '<', '>', '|'], "_");
    format!("{index:03}_{safe_name}")
}

impl Quarantine {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Quarantine { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn sessions_dir(&self) -> PathBuf {
        self.root.join("sessions")
    }

    pub fn objects_dir(&self) -> PathBuf {
        self.root.join("objects")
    }

    pub fn session_objects(&self, session_id: &str) -> Result<PathBuf> {
        validate_id(session_id)?;
        Ok(self.objects_dir().join(session_id))
    }

    pub fn session_dir(&self, session_id: &str) -> Result<PathBuf> {
        validate_id(session_id)?;
        Ok(self.sessions_dir().join(session_id))
    }

    pub fn manifest_path(&self, session_id: &str) -> Result<PathBuf> {
        Ok(self.session_dir(session_id)?.join("manifest.json"))
    }

    /// Create a new session (id is a UUID; the directory is created lazily).
    pub fn create_manifest(
        &self,
        session_id: &str,
        app_name: &str,
        mode: &str,
    ) -> Result<QuarantineManifest> {
        validate_id(session_id)?;
        std::fs::create_dir_all(self.session_dir(session_id)?)?;
        let manifest = QuarantineManifest::new(session_id, app_name, mode);
        self.save_manifest(&manifest)?;
        Ok(manifest)
    }

    /// Write the manifest atomically (temporary file + rename).
    pub fn save_manifest(&self, manifest: &QuarantineManifest) -> Result<()> {
        manifest.validate().map_err(Error::Validation)?;
        let path = self.manifest_path(&manifest.session_id)?;
        let temporary = path.with_extension("json.tmp");
        let json = serde_json::to_string_pretty(manifest)?;
        std::fs::write(&temporary, json)?;
        std::fs::rename(&temporary, &path)?;
        Ok(())
    }

    pub fn load_manifest(&self, session_id: &str) -> Result<QuarantineManifest> {
        let path = self.manifest_path(session_id)?;
        let json = std::fs::read_to_string(&path)?;
        let manifest: QuarantineManifest = serde_json::from_str(&json)?;
        manifest.validate().map_err(Error::Validation)?;
        Ok(manifest)
    }

    /// Update a manifest entry in place (status transitions).
    fn update_entry(
        &self,
        manifest: &mut QuarantineManifest,
        entry_id: &str,
        status: QuarantineStatus,
    ) -> Result<QuarantineEntry> {
        let entry = manifest
            .entries
            .iter_mut()
            .find(|e| e.id == entry_id)
            .ok_or_else(|| Error::Validation(format!("quarantine entry {entry_id} not found")))?;
        entry.status = status;
        entry.restored_at = matches!(
            status,
            QuarantineStatus::Restored | QuarantineStatus::RestoreFailed
        )
        .then(now_iso);
        let clone = entry.clone();
        self.save_manifest(manifest)?;
        Ok(clone)
    }

    /// All sessions, newest first. Unreadable manifests are skipped.
    pub fn list_sessions(&self) -> Vec<QuarantineSession> {
        let mut sessions: Vec<QuarantineSession> = Vec::new();
        let Ok(read) = std::fs::read_dir(self.sessions_dir()) else {
            return sessions;
        };
        for entry in read.flatten() {
            let Some(id) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if validate_id(&id).is_err() {
                continue;
            }
            let Ok(manifest) = self.load_manifest(&id) else {
                continue;
            };
            let entries = manifest.entries.len();
            let total_size = manifest.entries.iter().map(|e| e.size).sum();
            let restorable = manifest
                .entries
                .iter()
                .filter(|e| e.is_restorable())
                .count();
            let live = manifest
                .entries
                .iter()
                .filter(|e| e.status == QuarantineStatus::Quarantined)
                .count();
            let failed = manifest
                .entries
                .iter()
                .filter(|e| e.status == QuarantineStatus::RestoreFailed)
                .count();
            let settled = live == 0 || live == entries;
            let status = if failed > 0 {
                OperationStatus::Failed
            } else if settled {
                OperationStatus::Success
            } else {
                OperationStatus::Partial
            };
            sessions.push(QuarantineSession {
                id,
                created_at: manifest.created_at.clone(),
                app_name: manifest.app_name.clone(),
                entry_count: entries,
                restorable_count: restorable,
                total_size,
                status,
            });
        }
        sessions.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        sessions
    }

    /// Move a file or directory into the quarantine of a session.
    pub fn quarantine_file(
        &self,
        manifest: &mut QuarantineManifest,
        source: &Path,
        original_display: &str,
        size: u64,
    ) -> Result<QuarantineEntry> {
        let relative = storage_relative(source)?;
        let target = self.session_objects(&manifest.session_id)?.join(&relative);
        if !winpath::is_within(
            &winpath::key(&target.to_string_lossy()),
            &winpath::key(&self.objects_dir().to_string_lossy()),
        ) {
            return Err(Error::Validation(format!(
                "refusing to store {original_display} outside the quarantine"
            )));
        }
        // The kind follows the item on disk (a directory tree stays a directory entry).
        let kind = match filesystem::entry_kind(source) {
            Ok(filesystem::EntryKind::Directory) => QuarantineEntryKind::Directory,
            _ => QuarantineEntryKind::File,
        };
        let entry = QuarantineEntry {
            id: uuid::Uuid::new_v4().to_string(),
            session_id: manifest.session_id.clone(),
            kind,
            original_location: original_display.to_string(),
            original_native: Some(source.to_path_buf()),
            stored_path: Some(relative),
            size,
            created_at: now_iso(),
            status: QuarantineStatus::Quarantined,
            restored_at: None,
            registry_backup: None,
            component_backup: None,
        };
        // On the same volume the move is a single rename and the entry is recorded right
        // after it. Across volumes the copy is complete before the original is removed;
        // the entry is recorded between the two, so that an original which cannot be
        // removed completely still leaves a restorable entry rather than an unrecorded
        // copy in the quarantine.
        let mut recorded = false;
        let moved = filesystem::move_no_follow_with(source, &target, || {
            manifest.entries.push(entry.clone());
            recorded = true;
            self.save_manifest(manifest).map_err(std::io::Error::other)
        });
        match moved {
            Ok(()) => {}
            Err(error) if recorded => {
                return Err(Error::Validation(format!(
                    "{original_display} is stored in the quarantine, but the original could not be removed completely ({error}); it can be restored from the quarantine"
                )));
            }
            Err(error) => {
                return Err(Error::io(source.to_path_buf().to_string_lossy(), error));
            }
        }
        if !target.symlink_metadata().is_ok() {
            return Err(Error::io(
                target.to_string_lossy(),
                std::io::Error::other("the item did not arrive in quarantine"),
            ));
        }
        if !recorded {
            manifest.entries.push(entry.clone());
            self.save_manifest(manifest)?;
        }
        Ok(entry)
    }

    /// Store a registry backup (JSON + `.reg` export) in the session.
    pub fn quarantine_registry(
        &self,
        manifest: &mut QuarantineManifest,
        backup: &RegistryBackup,
        kind: QuarantineEntryKind,
    ) -> Result<QuarantineEntry> {
        let dir = self.session_dir(&manifest.session_id)?.join("registry");
        std::fs::create_dir_all(&dir)?;
        let index = manifest
            .entries
            .iter()
            .filter(|e| e.registry_backup.is_some())
            .count()
            + 1;
        let base = registry_backup_base(index, &backup.key_path);
        let json = serde_json::to_string_pretty(backup)?;
        std::fs::write(dir.join(format!("{base}.json")), json)?;
        crate::core::registry_cleaner::write_reg_file(
            &dir.join(format!("{base}.reg")),
            &crate::core::registry_cleaner::export_reg(backup),
        )?;
        let value_level = kind == QuarantineEntryKind::RegistryValue;
        let entry = QuarantineEntry {
            id: uuid::Uuid::new_v4().to_string(),
            session_id: manifest.session_id.clone(),
            kind,
            original_location: backup
                .values
                .first()
                .filter(|_| value_level)
                .map(|v| format!("{}\\{}", backup.full_path(), v.name))
                .unwrap_or_else(|| backup.full_path()),
            original_native: None,
            stored_path: None,
            size: 0,
            created_at: now_iso(),
            status: QuarantineStatus::Quarantined,
            restored_at: None,
            registry_backup: Some(backup.clone()),
            component_backup: None,
        };
        manifest.entries.push(entry.clone());
        self.save_manifest(manifest)?;
        Ok(entry)
    }

    /// `(entry id, .reg file)` of every registry backup of a session, in manifest order.
    pub fn registry_backup_files(
        &self,
        manifest: &QuarantineManifest,
    ) -> Result<Vec<(String, PathBuf)>> {
        let dir = self.session_dir(&manifest.session_id)?.join("registry");
        let mut files = Vec::new();
        let mut index = 0;
        for entry in &manifest.entries {
            if let Some(backup) = &entry.registry_backup {
                index += 1;
                files.push((
                    entry.id.clone(),
                    dir.join(format!(
                        "{}.reg",
                        registry_backup_base(index, &backup.key_path)
                    )),
                ));
            }
        }
        Ok(files)
    }

    /// Record a component that cannot be quarantined (service, task, startup entry) with its backup.
    pub fn record_component(
        &self,
        manifest: &mut QuarantineManifest,
        kind: QuarantineEntryKind,
        location: &str,
        backup: ComponentBackup,
    ) -> Result<QuarantineEntry> {
        let dir = self.session_dir(&manifest.session_id)?.join("components");
        std::fs::create_dir_all(&dir)?;
        let index = manifest
            .entries
            .iter()
            .filter(|e| e.component_backup.is_some())
            .count()
            + 1;
        let json = serde_json::to_string_pretty(&backup)?;
        std::fs::write(dir.join(format!("{index:03}.json")), json)?;
        let entry = QuarantineEntry {
            id: uuid::Uuid::new_v4().to_string(),
            session_id: manifest.session_id.clone(),
            kind,
            original_location: location.to_string(),
            original_native: None,
            stored_path: None,
            size: 0,
            created_at: now_iso(),
            status: QuarantineStatus::Quarantined,
            restored_at: None,
            registry_backup: None,
            component_backup: Some(backup),
        };
        manifest.entries.push(entry.clone());
        self.save_manifest(manifest)?;
        Ok(entry)
    }

    /// Locate the session manifest containing `entry_id`.
    pub fn find_entry(&self, entry_id: &str) -> Result<(QuarantineManifest, QuarantineEntry)> {
        for session in self.list_sessions() {
            if let Ok(manifest) = self.load_manifest(&session.id) {
                if let Some(entry) = manifest.entries.iter().find(|e| e.id == entry_id).cloned() {
                    return Ok((manifest, entry));
                }
            }
        }
        Err(Error::Validation(format!(
            "quarantine entry {entry_id} not found"
        )))
    }

    /// Absolute path of a stored file inside the quarantine (validated against the root).
    pub fn stored_path(&self, entry: &QuarantineEntry) -> Result<PathBuf> {
        let relative = entry
            .stored_path
            .as_ref()
            .ok_or_else(|| Error::Validation("entry has no stored path".into()))?;
        let full = self.session_objects(&entry.session_id)?.join(relative);
        if !winpath::is_within(
            &winpath::key(&full.to_string_lossy()),
            &winpath::key(&self.objects_dir().to_string_lossy()),
        ) || relative.to_string_lossy().contains("..")
        {
            return Err(Error::Validation("entry has an unsafe stored path".into()));
        }
        Ok(full)
    }

    /// Move a quarantined file or directory back to its original location. Never overwrites
    /// an existing item.
    pub fn restore_entry(
        &self,
        registry: &dyn Registry,
        entry_id: &str,
    ) -> Result<QuarantineEntry> {
        let (mut manifest, entry) = self.find_entry(entry_id)?;
        if !entry.is_restorable() {
            return Err(Error::Validation(format!(
                "entry {entry_id} cannot be restored ({})",
                entry.status.label()
            )));
        }
        match entry.kind {
            QuarantineEntryKind::File | QuarantineEntryKind::Directory => {
                let stored = self.stored_path(&entry)?;
                let target = entry
                    .original_native
                    .clone()
                    .ok_or_else(|| Error::Validation("entry has no original path".into()))?;
                if target.symlink_metadata().is_ok() {
                    let failed = self.update_entry(
                        &mut manifest,
                        entry_id,
                        QuarantineStatus::RestoreFailed,
                    )?;
                    return Err(Error::Validation(format!(
                        "cannot restore {}: the original location now exists again",
                        failed.original_location
                    )));
                }
                if let Some(parent) = target.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                filesystem::move_no_follow(&stored, &target)
                    .map_err(|error| Error::io(stored.clone().to_string_lossy(), error))?;
                if !target.symlink_metadata().is_ok() {
                    self.update_entry(&mut manifest, entry_id, QuarantineStatus::RestoreFailed)?;
                    return Err(Error::io(
                        target.to_string_lossy(),
                        std::io::Error::other("restore did not produce the item"),
                    ));
                }
                self.update_entry(&mut manifest, entry_id, QuarantineStatus::Restored)
            }
            QuarantineEntryKind::RegistryKey | QuarantineEntryKind::RegistryValue => {
                let backup = entry
                    .registry_backup
                    .as_ref()
                    .ok_or_else(|| Error::Validation("entry has no registry backup".into()))?;
                crate::core::registry_cleaner::restore_backup(registry, backup)?;
                self.update_entry(&mut manifest, entry_id, QuarantineStatus::Restored)
            }
            _ => Err(Error::Validation(format!(
                "{} entries can only be recreated manually",
                entry.kind.label()
            ))),
        }
    }

    /// Permanently delete one quarantined entry.
    pub fn purge_entry(&self, entry_id: &str) -> Result<()> {
        let (mut manifest, entry) = self.find_entry(entry_id)?;
        if entry.status == QuarantineStatus::Purged {
            return Ok(());
        }
        if entry.is_filesystem() && entry.status == QuarantineStatus::Quarantined {
            if let Ok(stored) = self.stored_path(&entry) {
                if stored.symlink_metadata().is_ok() {
                    filesystem::delete_tree_no_follow(&stored)
                        .map_err(|error| Error::io(stored.to_string_lossy(), error))?;
                }
                if let Ok(objects) = self.session_objects(&entry.session_id) {
                    prune_empty_dirs(stored.parent(), &objects);
                }
            }
        }
        self.update_entry(&mut manifest, entry_id, QuarantineStatus::Purged)?;
        Ok(())
    }

    /// Permanently delete everything that is still quarantined in a session (restored or
    /// purged entries only lose their backups).
    pub fn purge_session(&self, session_id: &str) -> Result<()> {
        let manifest = self.load_manifest(session_id)?;
        for entry in manifest
            .entries
            .iter()
            .filter(|e| e.status == QuarantineStatus::Quarantined)
            .cloned()
            .collect::<Vec<_>>()
        {
            self.purge_entry(&entry.id)?;
        }
        let dir = self.session_dir(session_id)?;
        let registry_dir = dir.join("registry");
        if registry_dir.is_dir() {
            let _ = filesystem::delete_tree_no_follow(&registry_dir);
        }
        let components_dir = dir.join("components");
        if components_dir.is_dir() {
            let _ = filesystem::delete_tree_no_follow(&components_dir);
        }
        let objects = self.session_objects(session_id)?;
        if objects.is_dir() && std::fs::read_dir(&objects)?.next().is_none() {
            let _ = std::fs::remove_dir(&objects);
        }
        Ok(())
    }

    /// Bytes currently occupied by quarantined objects and the number of stored files.
    pub fn storage_usage(&self) -> (u64, u64) {
        if !self.objects_dir().is_dir() {
            return (0, 0);
        }
        let (bytes, _) = filesystem::measure(
            &self.objects_dir(),
            &filesystem::SizeLimits {
                max_files: 100_000,
                deadline: None,
            },
        );
        let (files, _) = filesystem::count_entries(&self.objects_dir());
        (bytes, files)
    }
}

/// Remove empty directories from `start` upwards, stopping at (and keeping) `stop`.
fn prune_empty_dirs(start: Option<&Path>, stop: &Path) {
    let mut current = start;
    while let Some(dir) = current {
        if dir == stop || !dir.is_dir() {
            break;
        }
        if std::fs::read_dir(dir)
            .map(|mut read| read.next().is_some())
            .unwrap_or(true)
        {
            break;
        }
        if std::fs::remove_dir(dir).is_err() {
            break;
        }
        current = dir.parent();
    }
}

/// Session and entry ids are UUIDs; anything else (e.g. `..`) is refused.
fn validate_id(id: &str) -> Result<()> {
    if id.is_empty() || id.len() > 64 || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        return Err(Error::Validation(format!(
            "invalid quarantine identifier \"{id}\""
        )));
    }
    Ok(())
}

/// Path below the quarantine objects directory mirroring the original location.
fn storage_relative(original: &Path) -> Result<PathBuf> {
    let mut out = PathBuf::new();
    for component in original.components() {
        match component {
            Component::Prefix(prefix) => {
                let text = prefix
                    .as_os_str()
                    .to_string_lossy()
                    .replace(['\\', '/', ':'], "_");
                out.push(text.trim_start_matches('_'));
            }
            Component::RootDir => {
                if out.as_os_str().is_empty() {
                    out.push("root");
                }
            }
            Component::Normal(name) => {
                let text = name.to_string_lossy();
                if text.is_empty() || text == ".." || text == "." || text.contains(['\\', '/']) {
                    return Err(Error::Validation(format!(
                        "cannot store {original:?} safely"
                    )));
                }
                out.push(name);
            }
            Component::CurDir => {}
            Component::ParentDir => return Err(Error::InvalidPath(original.display().to_string())),
        }
    }
    if out.as_os_str().is_empty() {
        return Err(Error::Validation(format!(
            "cannot store {original:?} safely"
        )));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::quarantine::QuarantineStatus::*;
    use crate::windows::mock::MemoryRegistry;
    use crate::windows::registry::RegValueData as V;
    use crate::windows::registry::{RegRoot, RegView};

    fn fixture() -> (tempfile::TempDir, Quarantine, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let quarantine = Quarantine::new(dir.path().join("quarantine"));
        let app = dir.path().join("Apps/Zoom");
        std::fs::create_dir_all(app.join("bin")).unwrap();
        std::fs::write(app.join("bin/zoom.exe"), "binary").unwrap();
        (dir, quarantine, app)
    }

    #[test]
    fn quarantine_and_restore_a_directory() {
        let (_dir, quarantine, app) = fixture();
        let mut manifest = quarantine
            .create_manifest("session-1", "Zoom", "quarantine")
            .unwrap();
        let entry = quarantine
            .quarantine_file(&mut manifest, &app, r"C:\Apps\Zoom", 6)
            .unwrap();
        assert_eq!(entry.status, Quarantined);
        assert!(entry.is_filesystem() && entry.is_restorable());
        assert!(!app.exists(), "the original is gone");
        let stored = quarantine.stored_path(&entry).unwrap();
        assert!(
            stored.is_dir()
                && std::fs::read_to_string(stored.join("bin/zoom.exe")).unwrap() == "binary",
            "stored at {stored:?}"
        );
        assert!(stored.starts_with(quarantine.objects_dir().join("session-1")));
        let loaded = quarantine.load_manifest("session-1").unwrap();
        assert_eq!(loaded, manifest);
        let sessions = quarantine.list_sessions();
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].entry_count, 1);
        assert_eq!(sessions[0].restorable_count, 1);
        assert_eq!(sessions[0].total_size, 6);
        assert_eq!(sessions[0].status, OperationStatus::Success);
        let restored = quarantine
            .restore_entry(&MemoryRegistry::new(), &entry.id)
            .unwrap();
        assert_eq!(restored.status, Restored);
        assert_eq!(
            std::fs::read_to_string(app.join("bin/zoom.exe")).unwrap(),
            "binary",
            "back in place"
        );
        assert!(!stored.exists());
        let again = quarantine.restore_entry(&MemoryRegistry::new(), &entry.id);
        assert!(again.is_err(), "restored entries are not restorable again");
        let sessions = quarantine.list_sessions();
        assert_eq!(sessions[0].restorable_count, 0);
        assert_eq!(sessions[0].status, OperationStatus::Success);
    }

    #[test]
    fn restore_never_overwrites_and_errors_are_honest() {
        let (_dir, quarantine, app) = fixture();
        let mut manifest = quarantine
            .create_manifest("session-1", "Zoom", "quarantine")
            .unwrap();
        let entry = quarantine
            .quarantine_file(&mut manifest, &app, r"C:\Apps\Zoom", 6)
            .unwrap();
        std::fs::create_dir_all(&app).unwrap();
        std::fs::write(app.join("new.txt"), "new").unwrap();
        let error = quarantine
            .restore_entry(&MemoryRegistry::new(), &entry.id)
            .unwrap_err();
        assert!(error.to_string().contains("now exists again"), "{error}");
        let after = quarantine
            .load_manifest("session-1")
            .unwrap()
            .entries
            .remove(0);
        assert_eq!(after.status, RestoreFailed);
        assert!(after.is_restorable(), "a failed restore can be retried");
        assert_eq!(
            std::fs::read_to_string(app.join("new.txt")).unwrap(),
            "new",
            "the existing item is untouched"
        );
        assert_eq!(
            quarantine.storage_usage(),
            (6, 1),
            "6 bytes in one file are counted"
        );
        assert!(quarantine.find_entry("nope").is_err());
        assert!(
            quarantine.load_manifest("../escape").is_err(),
            "traversal ids are refused"
        );
        assert!(quarantine.session_dir("..\\x").is_err());
    }

    /// Across volumes the copy is complete before the original is removed. When that
    /// removal fails half-way (here: a sub-directory nobody may write to) the entry must
    /// still be recorded, because the quarantined copy is complete and restorable.
    /// Needs a second file system (`/dev/shm` on Linux); skipped where there is none.
    #[cfg(target_os = "linux")]
    #[test]
    fn cross_volume_move_records_the_entry_when_the_removal_fails() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let dir = tempfile::tempdir().unwrap();
        let quarantine = Quarantine::new(dir.path().join("quarantine"));
        let Ok(other) = tempfile::tempdir_in("/dev/shm") else {
            eprintln!("/dev/shm is not available; cross-volume quarantine check skipped");
            return;
        };
        let app = other.path().join("Apps/Zoom");
        std::fs::create_dir_all(app.join("locked")).unwrap();
        std::fs::write(app.join("zoom.exe"), "binary").unwrap();
        std::fs::write(app.join("locked/zoom.dll"), "library").unwrap();
        std::fs::set_permissions(app.join("locked"), std::fs::Permissions::from_mode(0o555))
            .unwrap();
        let device = |path: &Path| std::fs::metadata(path).map(|m| m.dev());
        if matches!(
            (device(&app), device(dir.path())),
            (Ok(a), Ok(b)) if a == b
        ) {
            eprintln!("the temporary directories share a file system; cross-volume quarantine check skipped");
            return;
        }
        let mut manifest = quarantine
            .create_manifest("session-1", "Zoom", "quarantine")
            .unwrap();
        let error = quarantine
            .quarantine_file(&mut manifest, &app, r"C:\Apps\Zoom", 13)
            .expect_err("the original cannot be removed completely");
        let message = error.to_string();
        assert!(
            message.contains("stored in the quarantine")
                && message.contains("restored from the quarantine"),
            "the user learns what happened: {message}"
        );
        let loaded = quarantine.load_manifest("session-1").unwrap();
        assert_eq!(loaded.entries.len(), 1, "the copy is recorded");
        let entry = &loaded.entries[0];
        assert_eq!(entry.status, Quarantined);
        let stored = quarantine.stored_path(entry).unwrap();
        assert_eq!(
            std::fs::read_to_string(stored.join("zoom.exe")).unwrap(),
            "binary"
        );
        assert_eq!(
            std::fs::read_to_string(stored.join("locked/zoom.dll")).unwrap(),
            "library",
            "the quarantined copy is complete"
        );
        assert!(
            app.join("locked/zoom.dll").exists(),
            "the file that could not be removed is still in place"
        );
        std::fs::set_permissions(app.join("locked"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
    }

    #[test]
    fn registry_backup_restore_and_purge() {
        let (_dir, quarantine, _app) = fixture();
        let registry = MemoryRegistry::new();
        registry.seed(
            RegRoot::Hkcu,
            RegView::System64,
            r"SOFTWARE\Zoom",
            vec![("version", V::String("5".into()))],
        );
        let backup = crate::core::registry_cleaner::backup_key(
            &registry,
            RegRoot::Hkcu,
            RegView::System64,
            r"SOFTWARE\Zoom",
        )
        .unwrap();
        let mut manifest = quarantine
            .create_manifest("session-2", "Zoom", "quarantine")
            .unwrap();
        let entry = quarantine
            .quarantine_registry(&mut manifest, &backup, QuarantineEntryKind::RegistryKey)
            .unwrap();
        assert_eq!(entry.kind, QuarantineEntryKind::RegistryKey);
        assert_eq!(entry.original_location, r"HKCU\SOFTWARE\Zoom");
        let dir = quarantine
            .session_dir("session-2")
            .unwrap()
            .join("registry");
        let files: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert!(
            files
                .iter()
                .any(|f| f.extension().is_some_and(|e| e == "json"))
                && files
                    .iter()
                    .any(|f| f.extension().is_some_and(|e| e == "reg"))
        );
        registry
            .delete_key(RegRoot::Hkcu, r"SOFTWARE\Zoom", RegView::System64)
            .unwrap();
        let restored = quarantine.restore_entry(&registry, &entry.id).unwrap();
        assert_eq!(restored.status, Restored);
        assert_eq!(
            registry.get(
                RegRoot::Hkcu,
                RegView::System64,
                r"SOFTWARE\Zoom",
                "version"
            ),
            Some(V::String("5".into()))
        );
        quarantine.purge_entry(&entry.id).unwrap();
        let after = quarantine.find_entry(&entry.id).unwrap().1;
        assert_eq!(after.status, Purged);
        assert!(!quarantine.restore_entry(&registry, &entry.id).is_ok());
    }

    #[test]
    fn purge_session_removes_objects_but_keeps_history() {
        let (_dir, quarantine, app) = fixture();
        let mut manifest = quarantine
            .create_manifest("session-3", "Zoom", "quarantine")
            .unwrap();
        let entry = quarantine
            .quarantine_file(&mut manifest, &app, r"C:\Apps\Zoom", 6)
            .unwrap();
        assert!(quarantine.purge_entry(&entry.id).is_ok());
        assert!(!quarantine.stored_path(&entry).unwrap().exists());
        assert_eq!(
            quarantine.list_sessions()[0].entry_count,
            1,
            "history is kept"
        );
        std::fs::create_dir_all(app.join("bin")).unwrap();
        std::fs::write(app.join("bin/zoom.exe"), "again").unwrap();
        let mut manifest = quarantine
            .create_manifest("session-4", "Zoom", "quarantine")
            .unwrap();
        quarantine
            .quarantine_file(&mut manifest, &app, r"C:\Apps\Zoom", 6)
            .unwrap();
        let stored = quarantine.stored_path(&manifest.entries[0]).unwrap();
        assert!(stored.is_dir());
        quarantine.purge_session("session-4").unwrap();
        assert!(!stored.exists(), "purged objects are gone");
        assert!(
            !quarantine.session_objects("session-4").unwrap().exists(),
            "empty object folders are removed"
        );
        let manifest = quarantine.load_manifest("session-4").unwrap();
        assert_eq!(manifest.entries[0].status, Purged);
        assert!(quarantine.purge_session("missing").is_err());
        let unsafe_entry = QuarantineEntry {
            stored_path: Some(PathBuf::from("../escape")),
            ..manifest.entries[0].clone()
        };
        assert!(
            quarantine.stored_path(&unsafe_entry).is_err(),
            "unsafe stored paths are refused"
        );
    }

    #[test]
    fn component_records_are_not_restorable_automatically() {
        let (dir, quarantine, _app) = fixture();
        let mut manifest = quarantine
            .create_manifest("session-5", "Zoom", "quarantine")
            .unwrap();
        let task = crate::windows::scheduled_tasks::TaskInfo {
            name: "Zoom Updater".into(),
            path: r"\Zoom\Zoom Updater".into(),
            enabled: true,
            state: "Ready".into(),
            executable: Some(r"C:\Apps\Zoom\zoom.exe".into()),
            arguments: None,
            working_directory: None,
            author: None,
            description: None,
        };
        let entry = quarantine
            .record_component(
                &mut manifest,
                QuarantineEntryKind::ScheduledTask,
                r"\Zoom\Zoom Updater",
                ComponentBackup::Task {
                    info: task,
                    xml: "<Task/>".into(),
                },
            )
            .unwrap();
        assert!(!entry.is_restorable());
        assert!(quarantine
            .restore_entry(&MemoryRegistry::new(), &entry.id)
            .is_err());
        assert!(dir
            .path()
            .join("quarantine/sessions/session-5/components")
            .is_dir());
        assert_eq!(
            QuarantineEntryKind::from_component(crate::models::scan_result::ComponentKind::Service),
            QuarantineEntryKind::Service
        );
    }
}
