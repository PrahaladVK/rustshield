// Moves threats into an isolated folder, logs them, and restores or deletes
// them on request.
//
// Quarantined files are stored XOR-encoded (extension `.rsq`) so they cannot be
// run by accident and other scanners do not keep re-detecting them. The
// folder's permissions (see acl.rs) also stop them being run or changed and
// keep other users out. Files quarantined by versions before 1.0.0 (extension
// `.quarantined`) were stored as-is and are restored as-is.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::acl;
use crate::db::{QuarantineItem, SignatureDb};
use crate::paths;

const XOR_KEY: u8 = 0xA5;
const ENCODED_EXT: &str = "rsq";

fn xor_in_place(data: &mut [u8]) {
    for byte in data.iter_mut() {
        *byte ^= XOR_KEY;
    }
}

/// Move a malicious file to quarantine and log it.
/// Works across drives: the file is read, encoded, written to the quarantine
/// folder and only then deleted from its original location.
pub fn quarantine_file(
    path: &Path,
    db: &Arc<SignatureDb>,
    sha256: &str,
    threat_name: &str,
) -> io::Result<PathBuf> {
    quarantine_into(&paths::quarantine_dir(), path, db, sha256, threat_name)
}

fn quarantine_into(
    dir: &Path,
    path: &Path,
    db: &Arc<SignatureDb>,
    sha256: &str,
    threat_name: &str,
) -> io::Result<PathBuf> {
    fs::create_dir_all(dir)?;
    // Not fatal: the file is still stored encoded if this fails.
    if let Err(e) = acl::harden_quarantine_dir(dir) {
        log::warn!("Could not lock down the quarantine folder: {}", e);
    }

    // Unique even if the same file is quarantined twice.
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let hash_prefix: String = sha256.chars().take(16).collect();
    let dest = dir.join(format!("{hash_prefix}_{nanos}.{ENCODED_EXT}"));

    let mut data = fs::read(path)?;
    xor_in_place(&mut data);
    fs::write(&dest, &data)?;

    if let Err(e) = fs::remove_file(path) {
        // Could not remove the original (locked, or no permission): undo so we
        // don't claim a file is quarantined while it is still in place.
        let _ = fs::remove_file(&dest);
        return Err(e);
    }

    let original_path = path.to_string_lossy().to_string();
    if let Err(e) = db.log_quarantine(sha256, threat_name, &original_path, &dest.to_string_lossy())
    {
        log::error!(
            "Quarantined '{}' but could not log it: {}",
            original_path,
            e
        );
    }
    log::info!("Quarantined '{}' → '{}'", original_path, dest.display());
    Ok(dest)
}

/// The entry for a file that is still in quarantine.
fn find_item(id: i64, db: &SignatureDb) -> io::Result<QuarantineItem> {
    db.get_quarantine_item(id)
        .map_err(io::Error::other)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "Quarantine entry not found"))
}

/// Restore a quarantined file to its original location.
/// Refuses to overwrite a file that now exists at that location.
pub fn restore_file(quarantine_item_id: i64, db: &Arc<SignatureDb>) -> io::Result<String> {
    let item = find_item(quarantine_item_id, db)?;

    let stored = Path::new(&item.quarantine_path);
    if !stored.exists() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "Quarantined file is missing from disk",
        ));
    }

    let original = Path::new(&item.original_path);
    if original.exists() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "A file already exists at the original location",
        ));
    }
    if let Some(parent) = original.parent() {
        fs::create_dir_all(parent)?;
    }

    let mut data = fs::read(stored)?;
    if stored.extension().and_then(|e| e.to_str()) == Some(ENCODED_EXT) {
        xor_in_place(&mut data);
    }
    fs::write(original, &data)?;
    fs::remove_file(stored)?;

    let _ = db.mark_restored(quarantine_item_id);
    log::info!(
        "Restored '{}' → '{}'",
        item.quarantine_path,
        item.original_path
    );
    Ok(item.original_path)
}

/// Permanently delete a quarantined file. Its history stays in the log.
pub fn delete_file(quarantine_item_id: i64, db: &Arc<SignatureDb>) -> io::Result<()> {
    let item = find_item(quarantine_item_id, db)?;

    match fs::remove_file(&item.quarantine_path) {
        Ok(()) => {}
        // Already gone from disk: still clear the entry.
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    db.mark_deleted(quarantine_item_id)
        .map_err(io::Error::other)?;
    log::info!(
        "Deleted quarantined file '{}' (was '{}')",
        item.quarantine_path,
        item.original_path
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quarantine_and_restore_round_trip() {
        let tmp = std::env::temp_dir().join(format!("rs_q_test_{}", std::process::id()));
        let qdir = tmp.join("q");
        fs::create_dir_all(&tmp).unwrap();
        let file = tmp.join("sample.bin");
        let content = b"not really malware, just test bytes";
        fs::write(&file, content).unwrap();

        let db = Arc::new(SignatureDb::open_in_memory().unwrap());
        let sha = crate::scanner::hash_file(&file).unwrap();
        let dest = quarantine_into(&qdir, &file, &db, &sha, "Test").unwrap();

        assert!(!file.exists(), "original should be removed");
        let stored = fs::read(&dest).unwrap();
        assert_ne!(stored.as_slice(), content, "stored copy must be encoded");

        let id = db.get_quarantine_items().unwrap()[0].id;
        let restored = restore_file(id, &db).unwrap();
        assert_eq!(fs::read(&restored).unwrap(), content);
        assert!(!dest.exists());
        assert!(db.get_quarantine_items().unwrap().is_empty());

        // Restoring again must fail cleanly.
        assert!(restore_file(id, &db).is_err());

        // The restored copy is an ordinary file again.
        assert!(fs::OpenOptions::new().append(true).open(&restored).is_ok());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn delete_removes_the_file_and_the_entry() {
        let tmp = std::env::temp_dir().join(format!("rs_q_del_{}", std::process::id()));
        let qdir = tmp.join("q");
        fs::create_dir_all(&tmp).unwrap();
        let file = tmp.join("sample.bin");
        fs::write(&file, b"test bytes to delete").unwrap();

        let db = Arc::new(SignatureDb::open_in_memory().unwrap());
        let sha = crate::scanner::hash_file(&file).unwrap();
        let dest = quarantine_into(&qdir, &file, &db, &sha, "Test").unwrap();
        let id = db.get_quarantine_items().unwrap()[0].id;

        delete_file(id, &db).unwrap();
        assert!(!dest.exists(), "quarantined copy should be gone");
        assert!(!file.exists(), "original must not come back");
        assert!(db.get_quarantine_items().unwrap().is_empty());
        assert!(
            restore_file(id, &db).is_err(),
            "deleted files can't be restored"
        );
        assert!(delete_file(id, &db).is_err());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[cfg(windows)]
    #[test]
    fn quarantined_files_cannot_be_run_or_changed() {
        use std::os::windows::fs::OpenOptionsExt;
        let tmp = std::env::temp_dir().join(format!("rs_q_acl_{}", std::process::id()));
        let qdir = tmp.join("q");
        fs::create_dir_all(&tmp).unwrap();
        let file = tmp.join("sample.bin");
        fs::write(&file, b"test bytes for permissions").unwrap();

        let db = Arc::new(SignatureDb::open_in_memory().unwrap());
        let sha = crate::scanner::hash_file(&file).unwrap();
        let dest = quarantine_into(&qdir, &file, &db, &sha, "Test").unwrap();

        // FILE_EXECUTE
        let run = fs::OpenOptions::new().access_mode(0x20).open(&dest);
        assert_eq!(run.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        let write = fs::OpenOptions::new().write(true).open(&dest);
        assert_eq!(write.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        // Reading (for restore) still works.
        assert!(fs::read(&dest).is_ok());

        let id = db.get_quarantine_items().unwrap()[0].id;
        delete_file(id, &db).unwrap();
        let _ = fs::remove_dir_all(&tmp);
    }
}
