<div align="center">

# <img src="docs/icons/shield.svg" width="36" height="36" alt="" align="center"> RustShield

**Free, lightweight virus protection for Windows**

[![Version](https://img.shields.io/badge/version-1.3.0-blue)](CHANGELOG.md)
[![CI](https://github.com/PrahaladVK/rustshield/actions/workflows/ci.yml/badge.svg)](https://github.com/PrahaladVK/rustshield/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/rust-1.87%2B-orange)](https://www.rust-lang.org/)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11-lightgrey)](https://www.microsoft.com/windows)

</div>

---

## What is RustShield?

RustShield is free virus protection for Windows 10 and 11. It watches the places
where harmful files usually arrive, such as your Downloads folder and Desktop,
and checks every new file the moment it appears. If a file is harmful,
RustShield moves it to a safe place called **quarantine**, where it can't run
or do any damage. You can scan your PC whenever you like, and nothing leaves
your computer.

## What it does

- <img src="docs/icons/shield-check.svg" width="18" height="18" alt="" align="top"> **Protects you in real time.** New files are checked as soon as they appear.
- <img src="docs/icons/scan-search.svg" width="18" height="18" alt="" align="top"> **Scans on demand.** A quick scan of the usual hiding spots and running
  programs, a full scan of every drive, or a scan of just the folder or file
  you choose.
- <img src="docs/icons/archive-restore.svg" width="18" height="18" alt="" align="top"> **Locks away threats.** Harmful files go to quarantine, and you can bring
  one back if you know it's safe.
- <img src="docs/icons/badge-check.svg" width="18" height="18" alt="" align="top"> **Lets you trust files.** Tell RustShield to skip files you trust, so they
  aren't flagged again.
- <img src="docs/icons/clipboard-list.svg" width="18" height="18" alt="" align="top"> **Keeps a clear history.** See what was found, when, and what was done
  about it, and save a report of any scan.
- <img src="docs/icons/sun-moon.svg" width="18" height="18" alt="" align="top"> **Light and dark mode.** It follows your Windows theme.

## Install

1. Go to the [latest release](https://github.com/PrahaladVK/rustshield/releases/latest).
2. Under **Assets**, download `RustShield_<version>_x64-setup.exe`. It's the
   only file you need: it installs the app and the protection that runs
   behind it. The other files are for developers.
3. Open the file you downloaded and follow the steps.
4. Open **RustShield** from the Start menu. Protection turns on by itself.

**"Windows protected your PC"?** Windows shows this for new apps that aren't
yet widely downloaded. Choose **More info**, then **Run anyway**. To be sure
your download wasn't changed along the way, compare it with the checksums in
`SHA256SUMS.txt` on the same release page:

```powershell
Get-FileHash .\RustShield_*_x64-setup.exe
```

## Updates

RustShield checks for a newer version each time it opens. When there is one,
it asks if you want to update; choose **Update now** and it closes, updates
and opens again by itself. Your quarantine, trusted files and history are
kept. You can also choose **Check for updates** at the bottom of the sidebar.

Updates are signed, and RustShield refuses any update whose signature doesn't
match, so a tampered download can't be installed.

Copies of RustShield downloaded before 6 December 2026 can't update
themselves. Install the latest version over them once (step 1 above) and
updates are automatic from then on.

## Using RustShield

| To… | Do this |
|-----|---------|
| Check that you're protected | Open the app. **Home** says *You're protected* when everything is on. |
| Scan your PC | Go to **Scan** and choose **Quick**, **Full** or **Custom**. |
| Scan one folder or file | **Scan → Custom**, then **Choose folder** or **Choose file**. |
| See what was found | Open **Activity**. Items marked *Needs review* weren't moved; you decide. |
| Get a file back from quarantine | **Quarantine → Restore**. Tick *Trust this file* so it isn't flagged again. |
| Remove a threat for good | **Quarantine → Delete**. The file is permanently removed from your PC. |
| Keep a record of a scan | When a scan finishes, choose **Save report** and pick where to save it. |
| Stop trusting a file | **Trusted files → Stop trusting**. |
| Update RustShield | Choose **Update now** when asked, or **Check for updates** in the sidebar. |
| Pause protection | Turn off **Real-time protection** on **Home**. It stays off until you turn it back on. |

## Questions

**Does it replace Windows Security (Defender)?** It works alongside it. You
can keep both running.

**Will it slow my PC down?** RustShield only checks files when they change,
and skips very large files when looking for patterns, so everyday use stays
fast. A full scan takes longer, and you can stop it at any time.

**Does it send my files anywhere?** No. Everything is checked on your PC, and
nothing is uploaded.

**A file I need was quarantined.** Open **Quarantine**, choose **Restore**,
and tick *Trust this file*.

**How do I try it safely?** Use the
[EICAR test file](https://www.eicar.org/download-anti-malware-testfile/), a
harmless file every antivirus treats as a threat. Windows Security usually
removes it first, so add a Windows Security exclusion for a test folder, put
the file there, and scan that folder with **Scan → Custom**.

**How do I uninstall it?** Windows **Settings → Apps → Installed apps →
RustShield → Uninstall**.

---

# For developers

The sections below explain how RustShield works and how to build it.

### Downloads on each release

| File | What it is |
|------|-----------|
| `RustShield_<version>_x64-setup.exe` or `.msi` | Desktop app with the detection engine bundled (installer) |
| `rustshield-engine-v<version>-x64.exe` | Detection engine on its own, with its local API |
| `rustshield-import-hashes-v<version>-x64.exe` | Imports SHA-256 signature lists |
| `*.sig`, `latest.json` | Update signatures and the update manifest the app reads |
| `SHA256SUMS.txt` | Checksums for the installers and programs |

The app talks to the engine on `http://127.0.0.1:7878` and starts it
automatically (since 1.1.0; before that, the engine had to be started first).
RustShield runs entirely in user mode, without a kernel driver.

### Detection Pipeline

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

### Feature history

| Feature | Since |
|---------|-------|
| SHA-256 signature scanning, hash importer | 0.1.0 |
| YARA-X rules (bundled in the executable, plus your own rules) | 0.1.0 / 0.2.0 |
| PE heuristics (entropy, W^X sections, packer names) | 0.1.0 |
| Real-time monitoring of 7 locations | 0.1.0 |
| Quick scan (folders + running processes), full scan (all drives), custom scan | 0.1.0 |
| Quarantine + restore, encoded quarantine storage, works across drives | 0.1.0 / 0.2.0 |
| Exception whitelist (hash + path) | 0.1.0 |
| Scan report (.txt) | 0.1.0 |
| Local API restricted to the RustShield app | 0.1.3 |
| Installers and SHA-256 checksums on every release | 0.1.2 |
| Redesigned app in plain language, folder/file picker for custom scans | 1.1.0 |
| Protection built into the installer and started automatically | 1.1.0 |
| Real-time protection switch that pauses and resumes monitoring | 1.1.0 |
| Save scan reports anywhere with a Save dialog, for every scan type | 1.2.0 |
| Permanently delete files from quarantine | 1.2.0 |
| Quarantine folder locked down with Windows permissions | 1.2.0 |
| Updates itself from GitHub releases, with signed updates | 1.3.0 |

### How it stores data

Everything lives in `%ProgramData%\RustShield` (usually `C:\ProgramData\RustShield`):

| Path | Contents |
|------|----------|
| `rustshield_signatures.db` | Signatures, scan history, quarantine log, exceptions |
| `Quarantine\*.rsq` | Quarantined files, XOR-encoded so they can't run; the folder is locked to SYSTEM, Administrators and the account running RustShield |
| `rules\*.yar` | Optional extra YARA rules, loaded at start-up |

RustShield never scans this folder. Set `RUSTSHIELD_DATA_DIR` to use a different
location (for example when testing).

### Security model

- The API listens on `127.0.0.1` only.
- Browser requests are accepted only from the RustShield app's own origins
  (`tauri://localhost`, `http://tauri.localhost`) and the Vite dev server
  (`http://localhost:1420`). Every other origin gets `403`, so a web page can't
  add exceptions or restore quarantined files.
- Quarantined files are stored encoded, and restoring never overwrites an
  existing file.
- The quarantine folder doesn't inherit `%ProgramData%` permissions: only
  SYSTEM, Administrators and the account running RustShield can open it, and
  every file in it denies execute and write to everyone, including its owner
  (check with `icacls C:\ProgramData\RustShield\Quarantine`).

- Updates come from this repository's latest release and must be signed
  with the project's update key; the public half is in
  `rustshield-gui/src-tauri/tauri.conf.json`. Anything else is refused.

See [SECURITY.md](.github/SECURITY.md) to report a vulnerability.

### Build from source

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

### Versioning

RustShield follows [Semantic Versioning](https://semver.org/):

| Change | Version bump | Example |
|--------|--------------|---------|
| Bug fixes and small patches | Patch | 1.0.0 → **1.0.1** |
| New features, backwards compatible | Minor | 1.0.1 → **1.1.0** |
| Breaking changes (API, data format) | Major | 1.x → **2.0.0** |

Every release is tagged `vX.Y.Z`. Pushing a tag builds and publishes the release
automatically. See [CHANGELOG.md](CHANGELOG.md) for the full history and
[CONTRIBUTING.md](CONTRIBUTING.md#versioning-and-releases) for the release steps.

### Roadmap

- [Layer 4: ML inference (ONNX/EMBER)](https://github.com/PrahaladVK/rustshield/issues/1)
- [Network connection monitor (IP Helper API)](https://github.com/PrahaladVK/rustshield/issues/2)
- [Process spawn monitor (ETW/WMI)](https://github.com/PrahaladVK/rustshield/issues/3)
- [Windows Service wrapper](https://github.com/PrahaladVK/rustshield/issues/4)

---

## License

MIT — see [`LICENSE`](LICENSE)
