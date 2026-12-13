# Changelog

All notable changes to RustShield are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
Versioning follows [Semantic Versioning](https://semver.org/).

---

## [Unreleased]

### Planned
- Layer 4: ML inference using an ONNX model trained on EMBER ([#1])
- Network monitor: active connection tracking via the IP Helper API ([#2])
- Process monitor: suspicious parent→child spawn detection via ETW/WMI ([#3])
- Windows Service wrapper for background operation ([#4])

---

## [1.3.1] — 2026-12-14

### Fixed
- **Save report** put a broken file name in the Save dialog after the first
  save, and remembered the whole file path instead of its folder ([#33])

### Changed
- The engine's API code is split by area (scans, and quarantine with trusted
  files), and real-time protection and on-demand scans now share one
  check-log-quarantine step instead of two copies ([#34])
- The app's screens each have their own file ([#34])
- New tests check that the engine's responses keep the fields the app reads,
  and run a scan through the API ([#34])
- CI also lints and format-checks the app, and runs clippy and tests on the
  desktop shell ([#34])

---

## [1.3.0] — 2026-12-06

### Added
- RustShield updates itself. When the app opens it checks for a newer
  version and offers to install it; **Check for updates** in the sidebar
  checks on demand. The installer closes the app, updates it and opens it
  again, and quarantine, trusted files and history are kept ([#32])
- Every update is signed, and the app refuses any download whose signature
  doesn't match ([#32])
- Older versions' downloads (1.0.0 to 1.2.0 and the 0.x previews with an app)
  were rebuilt with the updater, so they can update to the latest version too.
  Copies downloaded before 1.3.0 can't update themselves; install the latest
  version over them once ([#32])

### Changed
- One setup installs everything. `RustShield_<version>_x64-setup.exe` (or the
  `.msi`) installs the app together with its protection service (the
  engine), and opening RustShield starts both; there is nothing else to
  download or run. The separate `rustshield-engine` download is only for
  developers who want to run the engine on its own

### Fixed
- Installing over or uninstalling RustShield while protection was running
  could fail or leave the old protection service behind. The installer, the
  uninstaller and the updater now stop it first ([#32])

## [1.2.0] — 2026-12-06

### Added
- Save report opens a Save dialog, so a report for a quick, full or custom
  scan can be saved to any folder. RustShield remembers the last folder used
  and names the file after the scan type and time ([#31])
- Delete button in Quarantine that permanently removes a file from the PC,
  after a confirmation ([#31])
- Engine API: `DELETE /quarantine/{id}`

### Security
- The quarantine folder no longer inherits `%ProgramData%` permissions. Only
  SYSTEM, Administrators and the account running RustShield can open it, and
  every file in it denies execute and write to everyone, so a quarantined file
  can't be run or altered even if renamed. Applied at start-up and whenever a
  file is quarantined; restored files get normal permissions ([#5])

### Fixed
- Save report did nothing in the desktop app ([#31])

## [1.1.1] — 2026-12-04

### Fixed
- Files that only mention the antivirus test file (EICAR), such as source
  code, patches, archives and notes, were quarantined as threats. RustShield
  now detects only the real test file: the test string at the start of a file
  of at most 128 bytes ([#30])

## [1.1.0] — 2026-12-04

### Added
- Redesigned desktop app written for everyday users: Home, Scan, Activity,
  Quarantine and Trusted files pages, friendly threat names, places and times,
  and light and dark themes ([#29])
- Choose folder / Choose file buttons for custom scans ([#29])
- Live scan progress with a Stop button, and a saveable plain-text report ([#29])
- Restoring a quarantined file can also mark it as trusted ([#29])
- The installer includes the detection engine, and the app starts it
  automatically ([#29])
- Engine API: `GET`/`POST /protection`, and `protection_enabled` in `/status`

### Fixed
- The real-time protection switch had no effect. Turning it off now pauses
  monitoring, and the setting is kept across restarts ([#28])

## [1.0.1] — 2026-12-04

### Fixed
- Genuine Windows files (for example `apphelp.dll`) were quarantined because
  rules that look at which Windows functions a program uses matched them.
  Those rules now only report a file for review, and lower-severity matches
  inside the Windows system folders are treated as clean ([#26])
- The engine detected its own executable as malware, because the bundled
  rules were stored inside it as plain text. They are now stored encoded and
  decoded in memory at start-up ([#27])

## [1.0.0] — 2026-12-02

First production release. The engine API, database schema and quarantine format
are now stable: from here, fixes are released as 1.0.x, new features as 1.x.0,
and breaking changes only in a new major version.

### Changed
- README rewritten for installing from releases, the data folder, the security
  model, the versioning policy and the roadmap; the engine README documents the API
- CONTRIBUTING documents the versioning policy and release steps
- SECURITY lists 1.0.x as the supported line
- Minimum Rust version is 1.87, declared in `Cargo.toml`

## [0.2.0] — 2026-12-02

### Added
- Fixed data folder `%ProgramData%\RustShield` for the database, quarantine and
  user rules, so the engine works the same from any folder; override with the
  `RUSTSHIELD_DATA_DIR` environment variable ([#21])
- Bundled YARA rules are compiled into the executable; extra `.yar`/`.yara`
  files are loaded from `%ProgramData%\RustShield\rules`
- `/status` reports the number of loaded rule files and the data folder
- `import_hashes` validates SHA-256 values, skips `#` comments and reports
  skipped lines

### Changed
- YARA verdicts use each rule's `severity` meta: 7 or higher is malicious and
  quarantined, lower is reported as suspicious only ([#24])
- The EICAR rule's severity is 10, so EICAR still exercises the whole pipeline
- Quarantined files are stored XOR-encoded with the `.rsq` extension; files
  quarantined by earlier versions (`.quarantined`) still restore

### Fixed
- Quarantine works for files on any drive (copy, then delete, with rollback) ([#23])
- RustShield no longer scans its own data folder, so quarantining a file doesn't
  re-trigger the watcher ([#22])
- Restore refuses to overwrite a file that now exists at the original path
- YARA rule source files are not flagged by the rules they contain ([#24])

## [0.1.3] — 2026-12-02

### Security
- The local API accepted requests from any website (`Access-Control-Allow-Origin: *`),
  so a malicious page could add exceptions or restore quarantined threats. Requests
  from browser origins other than the RustShield app (and the Vite dev server) are
  now refused with `403`, including simple requests that skip the CORS preflight ([#19])

### Fixed
- Only one scan can run at a time; a second request gets `409 Conflict` ([#20])
- Custom scans of a path that doesn't exist return `400` instead of reporting a
  clean result; the GUI shows why a scan didn't start ([#20])
- A failed scan task no longer panics the `/scan` handler or leaves the progress
  stuck on "scanning" ([#18])
- Empty exception requests (no hash and no path) are rejected
- Negative history page numbers are clamped
- The engine exits with a clear message if port 7878 is already in use

## [0.1.2] — 2026-12-02

### Fixed
- Quick scan under-counted files from the running-process phase; the report and
  progress view now include every executable scanned ([#15])
- YARA layer read whole files into memory; files above 64 MB are now only
  hash-checked ([#16])
- Path exceptions and signature lookups are now case-insensitive, as Windows
  paths and hex hashes are ([#17])
- Database and progress locks recover after a panicking scan thread instead of
  breaking every later API call ([#18], part 1)

### Changed
- One version across the engine, GUI and Tauri manifests; CI checks it on every
  release tag ([#25])
- Release workflow now publishes the engine, the hash importer, the GUI
  installers (MSI and setup .exe) and `SHA256SUMS.txt`, with only that version's
  changelog notes
- CI runs `clippy -D warnings` and checks the Tauri shell compiles
- Engine `Cargo.lock` is committed for reproducible builds
- Removed leftover copies of `.github/` and `CHANGELOG.md` from `rustshield/`

### Added
- Unit tests for the database, entropy calculation and PE heuristics

## [0.1.1] — 2026-07-28

### Fixed
- GUI: added parentheses around `??` and `||` operator on App.tsx line 535
  to fix Babel parser error (Nullish coalescing mixed with logical operators)

## [0.1.0] — 2026-07-25

Initial release — core engine and desktop GUI functional end-to-end.

### Engine (Rust)

#### Detection Pipeline
- **Layer 0**: Exception whitelist — path and SHA-256 hash check (zero I/O, fastest path)
- **Layer 1**: SHA-256 signature matching against SQLite database seeded from public hash feeds
- **Layer 2**: YARA-X pattern scanning (VirusTotal's pure-Rust YARA rewrite, stable June 2025)
  - `eicar.yar` — EICAR standard test file detection
  - `ransomware.yar` — shadow copy deletion, ransom note keyword clusters
  - `suspicious_pe.yar` — process injection triad, anti-debug, LSASS access, PowerShell cradles
- **Layer 3**: PE structural heuristics — per-section Shannon entropy (threshold 7.4 bits/byte,
  >30% of non-resource sections), W^X section detection, known packer section names (UPX0/1/2, MPRESS…)
  - Multi-signal requirement (2+ indicators) reduces false positives on legitimate packed installers
  - Trusted path exclusion: System32, SysWOW64, Program Files skipped for heuristics

#### Real-time Protection
- File system watcher via `notify` crate (wraps `ReadDirectoryChangesW`)
- Monitors 7 locations resolved dynamically from `%USERPROFILE%` and `%TEMP%`:
  Downloads · Desktop · Documents · Temp · AppData Startup folder · Public Downloads · ProgramData
- Malicious files quarantined atomically within milliseconds of detection

#### Scanning
- **Quick scan**: user folders + Windows Temp + all currently running process executables
  (enumerated via `CreateToolhelp32Snapshot` / `QueryFullProcessImageNameW`)
- **Full scan**: all detected drive letters (A–Z enumerated at runtime)
- **Custom scan**: any user-specified directory path
- Live progress: files scanned, current file, current drive/location, elapsed time, threats found
- Cancellable at any point via `Arc<AtomicBool>` checked per file (zero lock overhead)
- Drive tiles show correct labels: drive letters for Full scan, folder abbreviations for Quick scan

#### Quarantine
- Atomic file move (same-volume `fs::rename`) to `C:\ProgramData\RustShield\Quarantine\`
- Original path + threat name recorded in `quarantine_log` table
- Restore: reverse move back to original path
- Post-restore exception option: add hash + path to whitelist

#### Data Layer
- SQLite with WAL journal mode (concurrent reads during watcher writes)
- Tables: `signatures`, `scan_log`, `quarantine_log`, `exceptions`
- Index on `(verdict, id DESC)` for paginated history queries
- Hash import tool: `cargo run --bin import_hashes -- hashes.csv`

#### API
- Local-only Axum REST API on `127.0.0.1:7878` (CORS-enabled for WebView)
- Routes: `/status`, `/scan`, `/scan/cancel`, `/scan/progress`, `/scan/report`,
  `/detections`, `/quarantine`, `/quarantine/restore`, `/exceptions`

### GUI (Tauri v2 + React + TypeScript)

- **Home**: protection status banner, RTP toggle with live watched-path list, last scan summary,
  threat stat cards, recent threat list
- **Scan**: Quick / Full / Custom preset selector, live progress with drive/location tile grid,
  process scan phase indicator, cancel button, post-scan report download (.txt)
- **History**: paginated detection log (50/page, intersection-observer infinite scroll),
  total detection count badge in sidebar
- **Quarantine**: list isolated files with restore modal (Yes/No exception prompt),
  manual exception button per file
- **Exceptions**: hash + path whitelist management, remove entries

### Tech Stack
- Rust 1.75+ · axum 0.7 · notify 6.1 · yara-x 0.x · rusqlite 0.31 (bundled)
- sha2 0.10 · walkdir 2 · tower-http 0.6 · tokio 1.x
- Tauri v2.x · React 18 · TypeScript · Vite 6
- Target: Windows 10 (build 1903+) / Windows 11 · x86_64-pc-windows-msvc

[Unreleased]: https://github.com/PrahaladVK/rustshield/compare/v1.3.1...HEAD
[1.3.1]: https://github.com/PrahaladVK/rustshield/compare/v1.3.0...v1.3.1
[1.3.0]: https://github.com/PrahaladVK/rustshield/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/PrahaladVK/rustshield/compare/v1.1.1...v1.2.0
[1.1.1]: https://github.com/PrahaladVK/rustshield/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/PrahaladVK/rustshield/compare/v1.0.1...v1.1.0
[1.0.1]: https://github.com/PrahaladVK/rustshield/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/PrahaladVK/rustshield/compare/v0.2.0...v1.0.0
[0.2.0]: https://github.com/PrahaladVK/rustshield/compare/v0.1.3...v0.2.0
[0.1.3]: https://github.com/PrahaladVK/rustshield/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/PrahaladVK/rustshield/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/PrahaladVK/rustshield/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/PrahaladVK/rustshield/releases/tag/v0.1.0

[#15]: https://github.com/PrahaladVK/rustshield/issues/15
[#16]: https://github.com/PrahaladVK/rustshield/issues/16
[#17]: https://github.com/PrahaladVK/rustshield/issues/17
[#18]: https://github.com/PrahaladVK/rustshield/issues/18
[#25]: https://github.com/PrahaladVK/rustshield/issues/25
[#19]: https://github.com/PrahaladVK/rustshield/issues/19
[#20]: https://github.com/PrahaladVK/rustshield/issues/20
[#21]: https://github.com/PrahaladVK/rustshield/issues/21
[#22]: https://github.com/PrahaladVK/rustshield/issues/22
[#23]: https://github.com/PrahaladVK/rustshield/issues/23
[#24]: https://github.com/PrahaladVK/rustshield/issues/24
[#26]: https://github.com/PrahaladVK/rustshield/issues/26
[#27]: https://github.com/PrahaladVK/rustshield/issues/27
[#28]: https://github.com/PrahaladVK/rustshield/issues/28
[#29]: https://github.com/PrahaladVK/rustshield/issues/29
[#30]: https://github.com/PrahaladVK/rustshield/issues/30
[#31]: https://github.com/PrahaladVK/rustshield/issues/31
[#32]: https://github.com/PrahaladVK/rustshield/issues/32
[#33]: https://github.com/PrahaladVK/rustshield/issues/33
[#34]: https://github.com/PrahaladVK/rustshield/issues/34
[#1]: https://github.com/PrahaladVK/rustshield/issues/1
[#2]: https://github.com/PrahaladVK/rustshield/issues/2
[#3]: https://github.com/PrahaladVK/rustshield/issues/3
[#4]: https://github.com/PrahaladVK/rustshield/issues/4
[#5]: https://github.com/PrahaladVK/rustshield/issues/5
