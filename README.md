<div align="center">

# 🛡 RustShield

**Lightweight Windows Endpoint Security Engine**

[![Version](https://img.shields.io/badge/version-1.0.0-blue)](CHANGELOG.md)
[![CI](https://github.com/PrahaladVK/rustshield/actions/workflows/ci.yml/badge.svg)](https://github.com/PrahaladVK/rustshield/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/rust-1.87%2B-orange)](https://www.rust-lang.org/)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11-lightgrey)](https://www.microsoft.com/windows)

</div>

---

## What is RustShield?

RustShield is a Windows antivirus / endpoint-protection engine written in Rust.
It combines a four-layer detection pipeline, real-time file system monitoring of
seven locations, running-process scanning, and a quarantine with restore, all
controlled from a native Tauri v2 desktop app. It runs entirely in user mode,
without a kernel driver.

## Install

Download the latest release from the
[Releases page](https://github.com/PrahaladVK/rustshield/releases/latest):

| File | What it is |
|------|-----------|
| `RustShield_<version>_x64-setup.exe` or `.msi` | Desktop app with protection built in (installer) |
| `rustshield-engine-v<version>-x64.exe` | Detection engine on its own, for running without the app |
| `rustshield-import-hashes-v<version>-x64.exe` | Imports SHA-256 signature lists |
| `SHA256SUMS.txt` | Checksums for every file above |

Run the installer and open RustShield. Since 1.1.0 the installer includes the
detection engine and the app starts it automatically, so there is nothing else to
run. (Before 1.1.0, start the engine first; the app talks to it on
`http://127.0.0.1:7878`.)

Windows may show a SmartScreen warning ("Windows protected your PC") because the
installer is not yet code-signed. Check the file against `SHA256SUMS.txt`, then
choose **More info → Run anyway**.

## Detection Pipeline

```
File arrives
   │
   ▼  Layer 0 — Exception whitelist   (path / hash, case-insensitive)
   │
   ▼  Layer 1 — SHA-256 signature DB  (SQLite, seeded from MalwareBazaar)
   │
   ▼  Layer 2 — YARA-X pattern rules  (severity ≥ 7 → malicious, < 7 → suspicious)
   │
   ▼  Layer 3 — PE structural heuristics  (per-section entropy + W^X + packers)
   │
Verdict: Clean / Suspicious / Malicious  →  Malicious files are quarantined
```

## Features

| Feature | Since |
|---------|-------|
| SHA-256 signature scanning, hash importer | 0.1.0 |
| YARA-X rules (bundled in the executable, plus your own rules) | 0.1.0 / 0.2.0 |
| PE heuristics (entropy, W^X sections, packer names) | 0.1.0 |
| Real-time monitoring of 7 locations | 0.1.0 |
| Quick scan (folders + running processes), full scan (all drives), custom scan | 0.1.0 |
| Quarantine + restore, encoded quarantine storage, works across drives | 0.1.0 / 0.2.0 |
| Exception whitelist (hash + path) | 0.1.0 |
| Scan report download (.txt) | 0.1.0 |
| Local API restricted to the RustShield app | 0.1.3 |
| Installers and SHA-256 checksums on every release | 0.1.2 |
| Redesigned app in plain language, folder/file picker for custom scans | 1.1.0 |
| Protection built into the installer and started automatically | 1.1.0 |
| Real-time protection switch that pauses and resumes monitoring | 1.1.0 |

## How it stores data

Everything lives in `%ProgramData%\RustShield` (usually `C:\ProgramData\RustShield`):

| Path | Contents |
|------|----------|
| `rustshield_signatures.db` | Signatures, scan history, quarantine log, exceptions |
| `Quarantine\*.rsq` | Quarantined files, XOR-encoded so they can't run |
| `rules\*.yar` | Optional extra YARA rules, loaded at start-up |

RustShield never scans this folder. Set `RUSTSHIELD_DATA_DIR` to use a different
location (for example when testing).

## Security model

- The API listens on `127.0.0.1` only.
- Browser requests are accepted only from the RustShield app's own origins
  (`tauri://localhost`, `http://tauri.localhost`) and the Vite dev server
  (`http://localhost:1420`). Every other origin gets `403`, so a web page can't
  add exceptions or restore quarantined files.
- Quarantined files are stored encoded, and restoring never overwrites an
  existing file.

See [SECURITY.md](.github/SECURITY.md) to report a vulnerability.

## Build from source

**Prerequisites:** Rust 1.87+, MSVC Build Tools, Node.js 20+, WebView2

```powershell
# Terminal 1: the engine
cd rustshield
cargo run --release

# Terminal 2: the desktop app
cd rustshield-gui
npm ci
npm run tauri dev
```

Build the installers yourself: run `cargo build --release` in `rustshield` first
(the installer bundles that engine), then `npx tauri build` in `rustshield-gui`.
Engine details, the API reference and the hash importer are in
[`rustshield/README.md`](rustshield/README.md).

## Test detection safely

The [EICAR test string](https://www.eicar.org/download-anti-malware-testfile/) is a
harmless file every antivirus treats as a threat. Windows Defender usually
removes it before RustShield sees it, so to watch RustShield handle it, add a
Defender exclusion for a test folder that you then scan with a custom scan.

## Versioning

RustShield follows [Semantic Versioning](https://semver.org/):

| Change | Version bump | Example |
|--------|--------------|---------|
| Bug fixes and small patches | Patch | 1.0.0 → **1.0.1** |
| New features, backwards compatible | Minor | 1.0.1 → **1.1.0** |
| Breaking changes (API, data format) | Major | 1.x → **2.0.0** |

Every release is tagged `vX.Y.Z`. Pushing a tag builds and publishes the release
automatically. See [CHANGELOG.md](CHANGELOG.md) for the full history and
[CONTRIBUTING.md](CONTRIBUTING.md#versioning-and-releases) for the release steps.

## Roadmap (1.1.0 and later)

- [Layer 4: ML inference (ONNX/EMBER)](https://github.com/PrahaladVK/rustshield/issues/1)
- [Network connection monitor (IP Helper API)](https://github.com/PrahaladVK/rustshield/issues/2)
- [Process spawn monitor (ETW/WMI)](https://github.com/PrahaladVK/rustshield/issues/3)
- [Windows Service wrapper](https://github.com/PrahaladVK/rustshield/issues/4)
- [ACL hardening on the quarantine folder](https://github.com/PrahaladVK/rustshield/issues/5)

## License

MIT — see [`LICENSE`](LICENSE)
