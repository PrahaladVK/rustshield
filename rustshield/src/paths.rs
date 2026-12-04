// paths.rs — where RustShield keeps its data, independent of the working directory

use std::path::{Path, PathBuf};

/// `%ProgramData%\RustShield`, or the folder next to the executable if
/// ProgramData is not available. Override with `RUSTSHIELD_DATA_DIR`.
pub fn data_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("RUSTSHIELD_DATA_DIR") {
        if !dir.trim().is_empty() {
            return PathBuf::from(dir);
        }
    }
    if let Ok(pd) = std::env::var("ProgramData") {
        return Path::new(&pd).join("RustShield");
    }
    exe_dir().join("data")
}

pub fn exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn db_path() -> PathBuf {
    data_dir().join("rustshield_signatures.db")
}

pub fn quarantine_dir() -> PathBuf {
    data_dir().join("Quarantine")
}

/// Present while the user has paused real-time protection.
pub fn protection_paused_marker() -> PathBuf {
    data_dir().join("protection-paused")
}

/// Extra user rules live here; the bundled rules are compiled into the binary.
pub fn user_rules_dir() -> PathBuf {
    data_dir().join("rules")
}

/// True for files RustShield owns (database, quarantine). These are never
/// scanned, otherwise quarantining a file would trigger the watcher again.
pub fn is_internal(path: &Path) -> bool {
    is_within(path, &data_dir())
}

/// Case-insensitive "is `path` the folder `dir` or inside it", matching whole
/// path components (so `C:\Data2` is not inside `C:\Data`).
fn is_within(path: &Path, dir: &Path) -> bool {
    let norm = |p: &Path| {
        p.to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_lowercase()
    };
    let (p, d) = (norm(path), norm(dir));
    !d.is_empty() && (p == d || p.starts_with(&format!("{}\\", d)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn internal_paths_are_detected_case_insensitively() {
        let inside = data_dir().join("Quarantine").join("x.quarantined");
        let upper = PathBuf::from(inside.to_string_lossy().to_uppercase());
        assert!(is_internal(&inside));
        assert!(is_internal(&upper));
        assert!(!is_internal(Path::new("Z:\\somewhere\\else.exe")));
    }
}

#[cfg(test)]
mod containment_tests {
    use super::*;

    #[test]
    fn sibling_folders_with_the_same_prefix_are_not_inside() {
        let dir = Path::new(r"C:\Data\RustShield");
        assert!(is_within(Path::new(r"C:\Data\RustShield"), dir));
        assert!(is_within(
            Path::new(r"c:\data\rustshield\Quarantine\a.rsq"),
            dir
        ));
        assert!(is_within(Path::new("C:/Data/RustShield/x"), dir));
        assert!(!is_within(Path::new(r"C:\Data\RustShield2\a.exe"), dir));
        assert!(!is_within(
            Path::new(r"C:\Data\RustShield_files\a.exe"),
            dir
        ));
    }
}
