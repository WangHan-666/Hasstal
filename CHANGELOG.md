# Changelog

All notable changes to Deep Uninstaller are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the version numbers follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

- Simpler, Revo-style window: one program list with large action buttons, sorting,
  double-click to uninstall and a right-click menu; technical details are folded away.
- Leftover scanning is part of the uninstall: results open directly afterwards, and
  nothing is pre-selected while the program is still installed.
- Indonesian interface (now the default; English and Chinese stay in Settings).
- New defaults: the program's own uninstaller window is shown, and cleanup moves files
  to the quarantine instead of starting as a dry run.
- Fixed: program sizes were shown 1024 times too large; detail rows ran off the window.

### Fixed

- Cross-volume moves into the quarantine (application on another drive than the
  quarantine) failed on Linux development hosts and in the Linux CI because the
  cross-device error code was assumed to be the Windows one; the standard library's
  `CrossesDevices` kind is now used.
- A cross-volume move whose original could not be removed completely left an unrecorded
  copy in the quarantine; the entry is now recorded before the original is removed and the
  message says that it can be restored.
- Read-only files (which many installers ship) stopped the deletion of a tree half-way;
  the attribute is cleared on the file itself and the removal retried.
- The all-users Start Menu and the public desktop were never discovered on a real machine,
  so leftover shortcuts there were neither found nor protected by the elevation rule.
- The Windows maintenance-task protection compared task paths case-sensitively although
  Windows does not.
- File system paths whose components end with a dot or a space (which Windows strips
  silently) could hide a protected location from the textual checks; they are refused now.
- Registry keys outside `Software\` (other than the designated application slots) were
  accepted by the validator although the scanner never enumerates them.
- A cleanup whose selection contained Medium-confidence items failed as a whole; the
  review now offers the explicit acceptance and otherwise runs the remaining items.
- The permanent-deletion confirmation asked to "type the application name" although the
  word `DELETE` was expected.
- Mirroring the quarantine sessions into the database dropped the entries of every
  earlier session from the mirror (wrong "items in quarantine" counts) because the row
  was replaced instead of updated.
- The release workflow could not package a release: an unbalanced quote in the
  checksum step made PowerShell fail.
- CI now also runs format, lint and tests on Linux, as the README describes.

## 1.0.0 - 2026-12-31

First public version.

### Added

- Detection of installed applications from the classic uninstall registrations (HKLM and
  HKCU, 32-bit and 64-bit registry views), MSI products and MSIX/Appx packages, with
  duplicate merging, hidden system components and warnings for broken registrations and
  shared runtimes.
- Uninstall workflow: command parsing and validation, quiet or interactive launch,
  elevation only when needed, monitoring with timeout, verification from the exit code
  and the system state (registration, folder, running processes), history record.
- MSI removal rebuilt from the product code (`msiexec /x {GUID} /passive|/quiet
  /norestart`, optional log file); MSIX removal through PowerShell's
  `Remove-AppxPackage` cmdlet with a validated package full name.
- Deep leftover scanner over the file system, the registry, services, scheduled tasks
  and startup entries with an evidence-based matching engine, ambiguity detection
  against all other installed applications and High/Medium/Low confidence levels.
- Safe cleanup with review of every planned step, dry run, quarantine (default) or
  permanent deletion, typed confirmation for large cleanups, background execution with
  cancellation between items and a report per item.
- Quarantine with manifest, restore (never overwriting) and purge; registry backups as
  JSON and `.reg` files before every registry modification.
- Windows Components page (services, scheduled tasks, startup entries) with enable or
  disable, backups before removal and the same ownership rules as the scanner.
- Bulk uninstall (sequential, per-application progress, leftover scan after each
  successful removal, review before deletion).
- History (uninstalls, cleanups, scans, registry backups, operation logs) stored in
  SQLite with migrations, integrity check and corruption recovery; JSON and Markdown
  export; pruning by date; daily rotated log files with retention.
- Settings for the scanner, cleanup, interface (English and Simplified Chinese, dark
  theme by default) and advanced options; destructive confirmations cannot be disabled.
- GitHub Actions workflows for continuous integration (format, clippy, tests, release
  build, artifact) and tagged releases (executable, zip with documentation, SHA-256 sums).

### Notes

- The automated tests use in-memory providers and temporary directories; they never
  modify a real Windows installation.
- Builds are not code-signed; Windows SmartScreen may warn.
