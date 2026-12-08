# RustShield

[![Version](https://img.shields.io/badge/version-1.3.0-blue)](CHANGELOG.md)
[![CI](https://github.com/PrahaladVK/rustshield/actions/workflows/ci.yml/badge.svg)](https://github.com/PrahaladVK/rustshield/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

A small antivirus for Windows 10 and 11, written in Rust. It watches the folders
where downloads and dropped files usually end up, checks new files as they
appear, and moves anything malicious into quarantine. It runs alongside Windows
Defender rather than replacing it, and nothing gets uploaded anywhere.

This is a personal project, so expect some rough edges. Bug reports are welcome
in [issues](https://github.com/PrahaladVK/rustshield/issues).

## Install

Download `RustShield_<version>_x64-setup.exe` from the
[latest release](https://github.com/PrahaladVK/rustshield/releases/latest) and
run it. That one file installs both the app and the scanning engine. Open
RustShield from the Start menu and protection starts by itself.

The installer isn't code-signed, so SmartScreen will probably warn you. Click
"More info", then "Run anyway". If you want to check the download, the hashes
are in `SHA256SUMS.txt` on the release page.

From 1.3.0 the app checks for updates when it starts and asks before installing
one. Updates are signed and it won't install one that doesn't verify. Versions
downloaded before 1.3.0 need the new installer run over them once.

To uninstall, go to Settings → Apps → Installed apps.

## What it does

- Watches Downloads, Desktop, Documents, Temp, the Startup folder,
  `C:\Users\Public\Downloads` and `C:\ProgramData`
- Quick scan (common locations plus running processes), full scan of every
  drive, or a custom scan of a folder or file you pick
- Quarantine with restore and permanent delete. Quarantined files are stored
  encoded and the folder is locked so they can't be run.
- A trusted-files list for false positives
- Scan reports you can save as .txt
- A switch to pause real-time protection

Each file goes through a whitelist check, a SHA-256 lookup against a signature
database (seeded from MalwareBazaar), YARA-X rules, and then some PE heuristics
(section entropy, writable + executable sections, known packer names). There's
no ML model yet; that's on the roadmap.

To try it out, use the
[EICAR test file](https://www.eicar.org/download-anti-malware-testfile/).
Defender will usually delete it first, so make a folder, add it as an exclusion
in Windows Security, put the file in there and run a custom scan on that folder.

## Building

You'll need Rust 1.87+, the MSVC build tools, Node.js 20+ and WebView2.

```powershell
# engine
cd rustshield
cargo run --release

# app, in a second terminal
cd rustshield-gui
npm ci
npm run tauri dev
```

For the installer, run `cargo build --release` in `rustshield` first (the
installer bundles that engine), then `npx tauri build` in `rustshield-gui`.

The engine runs as its own process and serves a local API on `127.0.0.1:7878`
that only accepts requests from the app. The app is Tauri + React. Data lives in
`%ProgramData%\RustShield`; set `RUSTSHIELD_DATA_DIR` to use somewhere else.
API docs and the hash importer are covered in
[`rustshield/README.md`](rustshield/README.md).

## More

- [CHANGELOG.md](CHANGELOG.md): what changed in each version
- [CONTRIBUTING.md](CONTRIBUTING.md): how to contribute, versioning and releases
- [SECURITY.md](.github/SECURITY.md): supported versions and reporting a vulnerability

Planned: an [ML layer (ONNX/EMBER)](https://github.com/PrahaladVK/rustshield/issues/1),
a [network monitor](https://github.com/PrahaladVK/rustshield/issues/2), a
[process spawn monitor](https://github.com/PrahaladVK/rustshield/issues/3) and
running as a [Windows service](https://github.com/PrahaladVK/rustshield/issues/4).

## License

MIT, see [LICENSE](LICENSE).
