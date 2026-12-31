# Deep Uninstaller

**A professional, safety-first deep uninstaller for Windows, written entirely in Rust.**

Deep Uninstaller lists what is installed on a Windows machine, runs each application's own
uninstaller and *verifies* what actually happened, then finds the leftovers the uninstaller
left behind (files, folders, registry keys and values, services, scheduled tasks, startup
entries) and removes them - only when several independent signals prove that they belong to
the application, with a review before every removal and a quarantine to put things back.

![CI](https://github.com/your-github-user/deep-uninstaller/actions/workflows/ci.yml/badge.svg)
![Release](https://github.com/your-github-user/deep-uninstaller/actions/workflows/release.yml/badge.svg)
![License](https://img.shields.io/badge/license-MIT-blue.svg)
![Rust](https://img.shields.io/badge/rust-1.95%2B-orange.svg)
![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0078D6.svg)

> The badge links point to `your-github-user`. After forking, replace it in `Cargo.toml`,
> `src/lib.rs` (`REPOSITORY`) and in this file with your GitHub user name.

## Table of contents

- [Why](#why)
- [Features](#features)
- [Safety model](#safety-model)
- [Screens of the application](#screens-of-the-application)
- [Requirements](#requirements)
- [Install](#install)
- [Build from source](#build-from-source)
- [Tests](#tests)
- [Project layout](#project-layout)
- [Data, logs and quarantine](#data-logs-and-quarantine)
- [Limits and honest notes](#limits-and-honest-notes)
- [Contributing](#contributing)
- [License](#license)

## Why

Classical "uninstaller" tools delete whatever looks like it belongs to a program. Deep
Uninstaller was built the other way round: nothing is removed unless the application's
ownership is *proven*, the user sees exactly what will happen, and every change can be
undone from a quarantine. It is a native Rust desktop application (egui/eframe, the
`windows` crate, SQLite): no web stack, no scripting runtime, no telemetry.

## Features

- **Detection of installed applications** - classic uninstall registrations in HKLM and
  HKCU, both registry views (32-bit and 64-bit), MSI products and MSIX/Appx packages;
  duplicates merged, system components hidden, broken registrations flagged (missing
  uninstaller, missing folder, shared runtimes).
- **Uninstall workflow** - the command is parsed and validated (`rundll32` scripts and
  unusual commands need an explicit confirmation, entries flagged *not removable* are
  refused), the uninstaller is launched (quiet or interactive, with UAC only when
  needed), monitored with a timeout (never killed), and the result is verified from the
  exit code **and** the system state (registration, folder, running processes). A leftover
  scan follows every uninstall.
- **MSI and MSIX** - MSI commands are rebuilt from the product code with the documented
  `msiexec /x {GUID} /passive|/quiet /norestart` switches and an optional log file; MSIX
  packages are removed through PowerShell's `Remove-AppxPackage` cmdlet with a validated
  package full name.
- **Deep leftover scanner** - filesystem (Program Files, ProgramData, AppData, user
  profile, temp, Start Menu/Desktop shortcuts), registry (vendor keys, uninstall
  leftovers, App Paths, COM classes, Run/RunOnce, MuiCache, Compatibility Assistant),
  services, scheduled tasks and startup entries. Every candidate is scored with an
  evidence-based matching engine and cross-checked against *all other installed
  applications* so that shared items are never attributed to a single one.
- **Confidence levels** - High, Medium, Low with the signals that produced them; only
  High-confidence items are recommended for cleanup; Medium items need an explicit opt-in.
- **Safe cleanup** - selection, totals, mode (quarantine, permanent deletion, dry run),
  preview of every planned step, a typed application name for large cleanups, execution in
  a background job with cancellation between items, and a report per item.
- **Quarantine and restore** - files are moved into a per-user quarantine with a manifest;
  registry keys and values are backed up as JSON *and* as `.reg` files before deletion and
  can be restored; restoring never overwrites something that re-appeared meanwhile.
- **Windows Components** - services, scheduled tasks and startup entries with enable /
  disable, backups (service configuration, task XML) before removal, and the same
  ownership rules as the scanner.
- **Bulk uninstall** - several applications uninstalled one after the other with per-
  application progress, a leftover scan after each successful removal and a review of
  everything that was found before anything is deleted.
- **History and logs** - every uninstall, cleanup, scan, quarantine session and registry
  backup is stored in SQLite; export to JSON or Markdown; pruning by date; daily rotated
  log files with retention.
- **Settings** - scanner scope and depth, time budget, quarantine location and size
  warning, dry-run by default, confirmation preferences (the confirmation safeguard
  itself cannot be switched off), language (English, 简体中文), theme (dark by default,
  light or system), log level, retention and uninstall timeout.
- **Background jobs** - scans and cleanups run off the UI thread; the interface never
  freezes and shows phases and progress; read-only work needs no administrator rights.

## Safety model

These rules are implemented in the engine and are independent of the interface:

- Windows system folders (`Windows`, `Program Files` root, `ProgramData` root, drive
  roots, user profiles), core services, boot drivers, shared runtimes (Visual C++,
  .NET, DirectX, ...), Windows maintenance tasks, and known system files are never
  removed, whatever the confidence.
- A name that merely resembles the application is never enough: several signals must
  agree (exact name, publisher, installation directory, executable references, product
  code, known locations, registry structure, shortcut targets, content).
- Items matched by several installed applications are flagged as shared and refused.
- Low-confidence items are never processed; medium-confidence items only after an
  explicit confirmation and only when the quarantine is enabled.
- Permanent deletion requires High confidence and excludes locations that may hold
  personal data.
- Every planned action is validated twice: when the plan is built and again right
  before it runs (the system may have changed since the scan).
- Registry keys and values are always backed up before they are deleted.
- Symlinks and junctions are never followed; paths are validated (absolute, no `..`,
  no wildcards, no root) and containment is checked before anything moves.
- An uninstaller is never assumed to have succeeded because it was launched: exit code
  *and* the resulting system state decide the recorded outcome.
- Cancel button: between items, before an uninstaller starts; a running uninstaller is
  always awaited (never killed), so that Windows Installer is never left half-way.
- Least privilege: the application runs with standard user rights (`asInvoker`), scans
  and reads need no administrator rights; elevation is requested explicitly for the
  operations that need it.

## Screens of the application

| Page | Purpose |
|---|---|
| Dashboard | Counts, quick actions, recent activity and scans |
| Installed Applications | Search, filter, details, uninstall, bulk selection |
| Deep Uninstaller | Guided uninstall with options, live progress, verification and leftover review |
| Leftover Scanner | Ad-hoc targets (history, broken registrations, typed names), scanner options, results |
| Windows Components | Services, scheduled tasks, startup entries |
| Quarantine | Sessions, entries, restore, purge, storage usage |
| Cleanup History | Uninstalls, cleanups, scans, registry backups, operation logs, export |
| Settings | Scanner, cleanup, interface, advanced options |
| About | Safety commitments, limits, environment |

A global header (logo, title, search, refresh, settings) is available on every page;
the dark theme is the default and all texts exist in English and Simplified Chinese.

## Requirements

- Windows 10 or Windows 11, x64.
- No runtime dependencies: SQLite is bundled and the interface renders with wgpu.
- Standard user rights for everything read-only; administrator rights only when an
  uninstaller or a machine-wide removal needs them (requested through UAC).

## Install

Download `deep-uninstaller-v<version>-windows-x64.exe` (or the `.zip` containing the
executable with the README, LICENSE and CHANGELOG) from the
[releases page](https://github.com/your-github-user/deep-uninstaller/releases) and check it
against `SHA256SUMS.txt`. Builds produced by this repository are **not code-signed**;
SmartScreen may show a warning.

## Build from source

```text
rustup toolchain install stable    # rust-toolchain.toml pins stable + rustfmt + clippy
cargo build --release --target x86_64-pc-windows-msvc
```

The build needs the Visual Studio C++ build tools (MSVC) and the Windows SDK. The
application icon, the manifest and the version information are embedded by `build.rs`
through the Windows SDK resource compiler (`rc.exe`); `llvm-rc` or `windres` are accepted
as replacements. When no resource compiler is found the build still succeeds and prints a
warning (the executable then ships without the embedded icon).

The whole application is Rust; the only external programs it ever runs are the
applications' own uninstallers, `msiexec.exe` and PowerShell's `Remove-AppxPackage`.

## Tests

```text
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets
```

The tests never touch a real Windows installation: the registry, the service manager and
the task scheduler are replaced by in-memory implementations and files live in temporary
directories. The suite compiles and runs on Windows (CI, `windows-latest`) and on Linux
with the in-memory providers, so the engine can be developed and tested anywhere. On a
non-Windows host the UI compiles for type-checking and unit tests only - the binary exits
with a message, there is no user interface outside Windows.

## Project layout

```text
Cargo.toml            manifest (library + binary, MSRV 1.95, pinned toolchain)
build.rs              embeds icon, manifest and version information (Windows resources)
assets/               application icons, resource script template, application manifest
src/
  main.rs             executable entry point
  lib.rs              crate root, constants
  models/             shared data types (applications, scan results, cleanup, history, settings)
  core/               platform-independent engine: detection, matching, scanner, safety,
                      cleanup engine, quarantine, registry cleaner, uninstall, bulk
  windows/            Windows integration: traits + Win32 implementations + in-memory mocks
                      (registry, services, scheduled tasks, startup, processes, filesystem, appx)
  database/           SQLite (rusqlite): connection handling, migrations, repositories
  services/           orchestration used by the UI (apps, uninstall, scanner, cleanup,
                      components, quarantine, history, task runner, platform)
  ui/                 egui/eframe interface: app shell, theme, components, i18n, pages
  utils/              errors, validation, logging, formatting, Windows path helpers
tests/                integration tests (detection, safety, cleanup, scanner, uninstall, storage)
tools/icon-gen/       development tool that generates the icons (Rust, not shipped)
.github/workflows/    ci.yml (build, lint, test, artifact), release.yml (tagged releases)
```

### Continuous integration and release

`.github/workflows/ci.yml` runs on every push and pull request on `windows-latest` and
`ubuntu-latest`: `cargo fmt --all -- --check`,
`cargo clippy --all-targets --all-features -- -D warnings`, `cargo check --all-targets` and
`cargo test --all-targets` (on Linux the tests use the in-memory providers, temporary
directories and - for the cross-volume moves - `/dev/shm` as a second file system). On the
Windows runner it also runs `cargo build --release --target x86_64-pc-windows-msvc` and
uploads the executable as the artifact `deep-uninstaller-windows-x64`.
`.github/workflows/release.yml` runs on pushed
`v*` tags: it checks that the tag matches the crate version, builds, packages
`deep-uninstaller-v<version>-windows-x64.exe` and a `.zip` (executable, README, LICENSE,
CHANGELOG), writes `SHA256SUMS.txt` and publishes the GitHub release with the workflow's
own token (`contents: write`, nothing else). All actions are pinned to full commit SHAs.

## Data, logs and quarantine

Everything is kept below `%LOCALAPPDATA%\DeepUninstaller`:

```text
deep-uninstaller.db       SQLite database (schema migrations, WAL mode, integrity-checked on open)
                          corrupt files are moved aside as <name>.corrupt-<timestamp>
logs/                     daily rotated log files (retention configurable)
quarantine/               sessions/<id>/manifest.json, objects/, registry/ (.json + .reg)
exports/                  history exports
```

Settings, the application snapshot, history, scans, quarantine sessions and registry
backups are stored in the database; a corrupt database is never opened: it is renamed and
a fresh one is created (the application says so on the dashboard).

## Limits and honest notes

- No tool can promise the complete removal of every trace; review the leftovers before
  removing them.
- An uninstaller is the application's own program: Deep Uninstaller launches it, waits
  for it and verifies the result, but cannot control what it does.
- MSIX/Store packages are removed through PowerShell's `Remove-AppxPackage` cmdlet (the
  package manager of Windows), not by a proprietary routine.
- Restoring a registry key from the quarantine is not transactional: a failure in the
  middle can leave a partially restored key (the `.reg` file remains available).
- The automated tests never modify a real Windows installation; they use in-memory
  providers and temporary directories.
- Builds from this repository are not code-signed unless a certificate is configured;
  Windows SmartScreen may warn when a binary is run for the first time.

## Contributing

Issues and pull requests are welcome. Please keep the safety rules above untouched, add
tests for every change in the engine (`src/core`, `src/windows`, `src/services`) and make
sure `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`
and `cargo test --all-targets` pass. UI strings live in `src/ui/i18n.rs` and must exist
in every language. The code and its comments are English; user-facing texts are
translated through the i18n table.

## License

[MIT](LICENSE)
