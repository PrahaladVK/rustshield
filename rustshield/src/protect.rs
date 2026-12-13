// What happens to a file once it has been checked, shared by real-time
// protection and on-demand scans: the verdict is logged, and threats are moved
// to quarantine.

use std::path::Path;
use std::sync::Arc;

use crate::db::SignatureDb;
use crate::quarantine;
use crate::scanner::{scan_file, Verdict};
use crate::yara_scanner::YaraEngine;

/// Checks one file and acts on the result. Returns `None` if the file
/// couldn't be read (locked, removed meanwhile, no permission).
pub fn check_file(path: &Path, db: &Arc<SignatureDb>, yara: &Arc<YaraEngine>) -> Option<Verdict> {
    let result = match scan_file(path, db, yara) {
        Ok(result) => result,
        Err(e) => {
            log::debug!("Skipped {}: {}", path.display(), e);
            return None;
        }
    };
    if let Err(e) = db.log_scan(&result.path, &result.sha256, result.verdict.label()) {
        log::warn!("Could not log the result for {}: {}", result.path, e);
    }

    let short_hash = result.sha256.get(..8).unwrap_or("");
    match &result.verdict {
        Verdict::Malicious(threat) => {
            log::warn!("THREAT  [{short_hash}]  {threat}  →  {}", result.path);
            if let Err(e) = quarantine::quarantine_file(path, db, &result.sha256, threat) {
                log::error!("Quarantine failed for {}: {}", result.path, e);
            }
        }
        Verdict::Suspicious(reason) => {
            log::warn!("SUSPECT [{short_hash}]  {reason}  →  {}", result.path);
        }
        Verdict::Clean => log::debug!("Clean: {}", result.path),
    }
    Some(result.verdict)
}
