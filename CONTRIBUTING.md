# Contributing to RustShield

Thank you for your interest in contributing! Bug reports, YARA rules,
documentation improvements and code fixes are all welcome.

---

## Table of Contents

- [Getting Started](#getting-started)
- [How to Contribute](#how-to-contribute)
- [Code Style](#code-style)
- [Commit Message Format](#commit-message-format)
- [Pull Request Process](#pull-request-process)
- [YARA Rule Contributions](#yara-rule-contributions)
- [Versioning and Releases](#versioning-and-releases)
- [Reporting Bugs](#reporting-bugs)

---

## Getting Started

### Prerequisites

- Rust 1.87+ (`https://rustup.rs`)
- Microsoft C++ Build Tools (MSVC linker)
- Node.js LTS v20+ and npm v10+
- WebView2 Runtime (Windows 11 includes it; Windows 10 installer at microsoft.com)

### Running locally

```powershell
# Terminal 1 — engine
cd rustshield
cargo run

# Terminal 2 — GUI
cd rustshield-gui
npm install
npm run tauri dev
```

### Running tests

```powershell
cd rustshield
cargo test
```

Tests never write real or test malware to disk. They use harmless marker
strings with their own temporary YARA rules, because Windows Defender blocks
EICAR files (and would fail the test run).

To try detection by hand, use the EICAR test string in a folder you have
excluded from Windows Defender, then run a custom scan of that folder.

---

## How to Contribute

### 1. Fork and branch

```powershell
git clone https://github.com/PrahaladVK/rustshield.git
cd rustshield
git checkout -b feat/your-feature-name
```

Use these branch name prefixes:

| Prefix | Use for |
|--------|---------|
| `feat/` | New features |
| `fix/` | Bug fixes |
| `docs/` | Documentation changes |
| `chore/` | Build, config, dependency updates |
| `yara/` | New or updated YARA rules |

### 2. Make your changes

- Keep changes focused — one feature or fix per pull request
- Add or update comments in Rust files where the logic is non-obvious
- If you add a new detection technique, add a brief explanation of the
  research or source it is based on

### 3. Test before submitting

```powershell
cargo test                                 # all tests pass
cargo clippy --all-targets -- -D warnings  # no warnings
cargo fmt --check                          # code is formatted
```

---

## Code Style

### Rust (engine)

- Follow standard Rust idioms — `cargo fmt` and `cargo clippy` are enforced
- Use `log::info!` / `log::warn!` / `log::error!` — no `println!` in
  production code paths
- Wrap shared state in `Arc<Mutex<T>>` — document why a Mutex is needed
  vs an `AtomicBool`
- Error handling: use `?` propagation; avoid `.unwrap()` except in tests
  or seeding code with a comment explaining why it is safe

### TypeScript / React (GUI)

- No external styling libraries — keep using inline styles matching the
  existing design tokens in `App.tsx`
- All icons must be inline SVG paths — no external icon library imports
- No `localStorage` or `sessionStorage` — all state stays in React state

### YARA rules

- Every rule **must** include a `meta` block with `description` and `severity`
- Rules targeting PE files must include `uint16(0) == 0x5A4D` as a condition
- Include a `filesize` guard to avoid scanning very large files
- New rules go in the appropriate existing file or a clearly named new `.yar`
  file in `rustshield/rules/`

---

## Commit Message Format

Follow [Conventional Commits](https://www.conventionalcommits.org/):

```
<type>: <short description>

[optional body]
```

Types: `feat` `fix` `docs` `chore` `yara` `refactor` `test`

Examples:
```
feat: add Shannon entropy check to PE section analysis
fix: parentheses around ?? and || in App.tsx (Babel parser error)
yara: add rule for Cobalt Strike beacon strings
docs: update CHANGELOG with v0.1.1 entry
```

---

## Pull Request Process

1. Ensure `cargo test`, `cargo clippy --all-targets -- -D warnings` and `cargo fmt --check` all pass
2. Update `CHANGELOG.md` under `## [Unreleased]` with what you changed
3. Open a pull request against the `main` branch
4. Fill in the PR description — what changed, why, and how to test it
5. A maintainer will review within a few days

Pull requests that break the build, add `.unwrap()` without justification,
or include test/real malware samples will be closed immediately.

---

## YARA Rule Contributions

YARA rule contributions are especially welcome. Before submitting:

- Give the rule a `severity` (1–10): 7 and above quarantines, lower only
  reports the file as suspicious
- Check it does not fire on common benign files (installers, system tools)
- Cite the source or research the rule is based on in the `meta` block
- Rules **must not** contain or reference actual malware samples

---

## Versioning and Releases

RustShield follows [Semantic Versioning](https://semver.org/). The engine,
`rustshield-gui/package.json`, `tauri.conf.json` and the Tauri `Cargo.toml`
always carry the same version.

| Change | Bump | Example |
|--------|------|---------|
| Bug fix or small patch, no new behaviour | Patch | 1.0.0 → 1.0.1 |
| New feature, backwards compatible | Minor | 1.0.1 → 1.1.0 |
| Breaking change to the API, database or quarantine format | Major | 1.x → 2.0.0 |

### Cutting a release

1. Move the `## [Unreleased]` entries in `CHANGELOG.md` into a new
   `## [X.Y.Z] — YYYY-MM-DD` section and add its compare link at the bottom
2. Set the version in `rustshield/Cargo.toml`, `rustshield-gui/package.json`,
   `rustshield-gui/package-lock.json`, `rustshield-gui/src-tauri/tauri.conf.json`
   and `rustshield-gui/src-tauri/Cargo.toml`, then run `cargo update -w` in both
   Rust folders so the lock files match
3. Update the version badge in `README.md` and `VERSION` in
   `rustshield-gui/src/App.tsx` (shown in the app's sidebar)
4. Commit as `release: vX.Y.Z`, then tag and push:

```powershell
git tag -a vX.Y.Z -m "RustShield vX.Y.Z"
git push origin main vX.Y.Z
```

The **Release** workflow checks the tag matches every manifest, runs the tests,
builds the engine, importer and installers, and publishes the GitHub release with
that version's changelog section and `SHA256SUMS.txt`. It also signs the
installers and publishes `latest.json`, which installed apps read to find
updates. Signing needs the `TAURI_SIGNING_PRIVATE_KEY` repository secret (the
private half of the key whose public half is in `tauri.conf.json`); the
workflow stops if it's missing. Keep a backup of that key: without it,
installed copies can't receive updates.

---

## Reporting Bugs

Open a [GitHub Issue](https://github.com/PrahaladVK/rustshield/issues/new/choose)
using the **Bug report** template. Include:

- RustShield version (shown in the app sidebar and in the engine's first log line)
- Windows version
- Steps to reproduce
- Engine log output (`$env:RUST_LOG="debug"; cargo run`)

For **security vulnerabilities**, do not open a public issue —
see [SECURITY.md](.github/SECURITY.md) instead.

---

## Questions?

Open a [Discussion](https://github.com/PrahaladVK/rustshield/discussions)
or mention it in an issue. 

Thank you for contributing!
