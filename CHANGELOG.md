# Changelog

All notable changes to Deep Uninstaller are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the version numbers follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

- Nothing yet.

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
