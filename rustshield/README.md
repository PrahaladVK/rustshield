# RustShield engine

The detection engine and local API behind the RustShield desktop app.
For an overview, installation and the versioning policy, see the
[main README](../README.md). Version history is in [CHANGELOG.md](../CHANGELOG.md).

## Run

```powershell
cargo run --release
# API ready on http://127.0.0.1:7878
```

Logging uses `env_logger`: `$env:RUST_LOG="debug"; cargo run` shows every file scanned.

| Environment variable | Default | Purpose |
|----------------------|---------|---------|
| `RUSTSHIELD_DATA_DIR` | `%ProgramData%\RustShield` | Database, quarantine and extra rules |
| `RUST_LOG` | `info` | Log level |

## Detection pipeline

| Layer | Source | Verdict |
|-------|--------|---------|
| 0. Exceptions | `exceptions` table, by path or SHA-256 (case-insensitive) | Clean |
| 1. Signatures | `signatures` table, SHA-256 | Malicious |
| 2. YARA-X | Bundled `rules/*.yar` + `%ProgramData%\RustShield\rules` | `severity` ≥ 7 malicious, otherwise suspicious |
| 3. PE heuristics | Section entropy ≥ 7.4, W^X sections, packer names; 2+ signals | Suspicious |

Files over 64 MB are hash-checked only. YARA rule sources (`.yar`, `.yara`) are
not pattern-matched against the rules. Heuristics skip `System32`, `SysWOW64`,
`WinSxS` and `Program Files`.

Malicious files are quarantined: copied into `Quarantine\` XOR-encoded as `.rsq`,
then removed from their original location (rolled back if removal fails).

## API

All routes are on `http://127.0.0.1:7878`. Requests that carry an `Origin` header
are accepted only from `tauri://localhost`, `http://tauri.localhost`,
`https://tauri.localhost`, `http://localhost:1420` and `http://127.0.0.1:1420`.

| Method | Route | Description |
|--------|-------|-------------|
| GET | `/status` | Version, uptime, watched paths, drives, rule-file count, data folder, `protection_enabled` |
| GET / POST | `/protection` | Read or set real-time protection: `{"enabled": false}` pauses monitoring (kept across restarts) |
| POST | `/scan` | `{"path": "__QUICK__" \| "__FULL__" \| "<folder or file>"}`; `409` if a scan is running, `400` if the path doesn't exist |
| POST | `/scan/cancel` | Cancel the running scan |
| GET | `/scan/progress` | Live progress |
| GET | `/scan/report` | Report of the last scan |
| GET | `/detections?page=0&per_page=50` | Detection history |
| GET | `/quarantine` | Quarantined files |
| POST | `/quarantine/restore` | `{"id": 1, "add_exception": true}` |
| DELETE | `/quarantine/{id}` | Permanently delete a quarantined file; `404` if it isn't in quarantine |
| GET / POST | `/exceptions` | List / add (`sha256` and/or `file_path` required) |
| DELETE | `/exceptions/{id}` | Remove an exception |

## Seed the signature database

Export a hash list from [MalwareBazaar](https://bazaar.abuse.ch/export/) as
`sha256,threat_name` lines (lines starting with `#` are skipped):

```powershell
cargo run --release --bin import_hashes -- hashes.csv
```

It writes to the same database as the engine.

## Add YARA rules

Drop `.yar` files into `%ProgramData%\RustShield\rules` and restart the engine.
Give every rule a `severity` meta (1–10). 7 and above quarantines, lower only
reports. See [CONTRIBUTING.md](../CONTRIBUTING.md#yara-rule-contributions).

## Tests

```powershell
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

The tests use harmless marker strings and their own temporary rules instead of
EICAR, because Windows Defender blocks EICAR files from being written.

## Layout

```
src/
├── main.rs           Start-up: data folder, database, rules, watcher, API
├── paths.rs          Data folder locations
├── api.rs            Axum REST API and origin check
├── scanner.rs        Detection pipeline
├── full_scan.rs      Directory and running-process scans
├── watcher.rs        Real-time file monitor
├── quarantine.rs     Quarantine and restore
├── process_scan.rs   Running process enumeration (Win32)
├── yara_scanner.rs   YARA-X wrapper with bundled rules
├── db.rs             SQLite: signatures, scan log, quarantine, exceptions
└── bin/import_hashes.rs
rules/                Bundled YARA rules (compiled into the binary)
```
