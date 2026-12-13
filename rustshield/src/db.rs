use rusqlite::{params, Connection, Result, Row};
use serde::Serialize;
use std::sync::{Mutex, MutexGuard};

/// `quarantine_log.restored` values. Only `IN_QUARANTINE` rows are listed.
const IN_QUARANTINE: i64 = 0;
const RESTORED: i64 = 1;
const DELETED: i64 = 2;

const QUARANTINE_COLUMNS: &str =
    "id, sha256, threat_name, original_path, quarantine_path, quarantined_at";

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct Detection {
    pub file_path: String,
    pub sha256: String,
    pub verdict: String,
    pub timestamp: String,
}

#[derive(Serialize, Clone)]
pub struct QuarantineItem {
    pub id: i64,
    pub sha256: String,
    pub threat_name: String,
    pub original_path: String,
    pub quarantine_path: String,
    pub quarantined_at: String,
}

#[derive(Serialize, Clone)]
pub struct ExceptionItem {
    pub id: i64,
    pub sha256: Option<String>,
    pub file_path: Option<String>,
    pub file_name: String,
    pub reason: Option<String>,
    pub added_at: String,
}

fn detection_from_row(row: &Row) -> Result<Detection> {
    Ok(Detection {
        file_path: row.get(0)?,
        sha256: row.get(1)?,
        verdict: row.get(2)?,
        timestamp: row.get(3)?,
    })
}

fn quarantine_item_from_row(row: &Row) -> Result<QuarantineItem> {
    Ok(QuarantineItem {
        id: row.get(0)?,
        sha256: row.get(1)?,
        threat_name: row.get(2)?,
        original_path: row.get(3)?,
        quarantine_path: row.get(4)?,
        quarantined_at: row.get(5)?,
    })
}

fn exception_from_row(row: &Row) -> Result<ExceptionItem> {
    Ok(ExceptionItem {
        id: row.get(0)?,
        sha256: row.get(1)?,
        file_path: row.get(2)?,
        file_name: row.get(3)?,
        reason: row.get(4)?,
        added_at: row.get(5)?,
    })
}

pub struct SignatureDb {
    conn: Mutex<Connection>,
}

impl SignatureDb {
    pub fn open<P: AsRef<std::path::Path>>(path: P) -> Result<Self> {
        Self::init(Connection::open(path)?)
    }

    /// In-memory database, used by tests.
    #[allow(dead_code)]
    pub fn open_in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.execute_batch(
            "
            PRAGMA journal_mode=WAL;
            PRAGMA synchronous=NORMAL;

            CREATE TABLE IF NOT EXISTS signatures (
                sha256 TEXT PRIMARY KEY, threat_name TEXT NOT NULL, severity INTEGER NOT NULL DEFAULT 5
            );
            CREATE TABLE IF NOT EXISTS scan_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                file_path TEXT NOT NULL, sha256 TEXT NOT NULL, verdict TEXT NOT NULL,
                timestamp TEXT NOT NULL DEFAULT (datetime('now','localtime'))
            );
            CREATE INDEX IF NOT EXISTS idx_scan_verdict ON scan_log (verdict, id DESC);

            CREATE TABLE IF NOT EXISTS quarantine_log (
                id               INTEGER PRIMARY KEY AUTOINCREMENT,
                sha256           TEXT NOT NULL,
                threat_name      TEXT NOT NULL,
                original_path    TEXT NOT NULL,
                quarantine_path  TEXT NOT NULL,
                quarantined_at   TEXT NOT NULL DEFAULT (datetime('now','localtime')),
                restored         INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS exceptions (
                id        INTEGER PRIMARY KEY AUTOINCREMENT,
                sha256    TEXT,
                file_path TEXT,
                file_name TEXT NOT NULL,
                reason    TEXT,
                added_at  TEXT NOT NULL DEFAULT (datetime('now','localtime'))
            );
            ",
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// A panic in another thread while it held the lock does not corrupt
    /// SQLite, so recover the guard instead of panicking too.
    fn conn(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    // ── Signatures ─────────────────────────────────────────────────────
    pub fn add_signature(&self, sha256: &str, threat_name: &str, severity: i32) -> Result<()> {
        self.conn().execute(
            "INSERT OR REPLACE INTO signatures (sha256, threat_name, severity) VALUES (?1, ?2, ?3)",
            params![sha256.to_ascii_lowercase(), threat_name, severity],
        )?;
        Ok(())
    }

    /// The threat name and severity for a known-bad hash.
    pub fn lookup(&self, sha256: &str) -> Result<Option<(String, i32)>> {
        let conn = self.conn();
        let mut stmt =
            conn.prepare("SELECT threat_name, severity FROM signatures WHERE sha256 = ?1")?;
        let mut rows = stmt.query(params![sha256.to_ascii_lowercase()])?;
        match rows.next()? {
            Some(row) => Ok(Some((row.get(0)?, row.get(1)?))),
            None => Ok(None),
        }
    }

    // ── Scan log ───────────────────────────────────────────────────────
    pub fn log_scan(&self, file_path: &str, sha256: &str, verdict: &str) -> Result<()> {
        self.conn().execute(
            "INSERT INTO scan_log (file_path, sha256, verdict) VALUES (?1, ?2, ?3)",
            params![file_path, sha256, verdict],
        )?;
        Ok(())
    }

    pub fn max_log_id(&self) -> Result<i64> {
        self.conn()
            .query_row("SELECT COALESCE(MAX(id), 0) FROM scan_log", [], |row| {
                row.get(0)
            })
    }

    /// Detections logged after `since_id`, oldest first.
    pub fn detections_since(&self, since_id: i64) -> Result<Vec<Detection>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT file_path, sha256, verdict, timestamp FROM scan_log
             WHERE id > ?1 AND verdict != 'clean' ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(params![since_id], detection_from_row)?;
        rows.collect()
    }

    /// One page of detections, newest first.
    pub fn get_detections(&self, page: i64, per_page: i64) -> Result<Vec<Detection>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT file_path, sha256, verdict, timestamp FROM scan_log
             WHERE verdict != 'clean' ORDER BY id DESC LIMIT ?1 OFFSET ?2",
        )?;
        let rows = stmt.query_map(params![per_page, page * per_page], detection_from_row)?;
        rows.collect()
    }

    pub fn count_detections(&self) -> Result<i64> {
        self.conn().query_row(
            "SELECT COUNT(*) FROM scan_log WHERE verdict != 'clean'",
            [],
            |row| row.get(0),
        )
    }

    // ── Quarantine ─────────────────────────────────────────────────────
    pub fn log_quarantine(
        &self,
        sha256: &str,
        threat_name: &str,
        original_path: &str,
        quarantine_path: &str,
    ) -> Result<i64> {
        let conn = self.conn();
        conn.execute(
            "INSERT INTO quarantine_log (sha256, threat_name, original_path, quarantine_path)
             VALUES (?1, ?2, ?3, ?4)",
            params![sha256, threat_name, original_path, quarantine_path],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn get_quarantine_items(&self) -> Result<Vec<QuarantineItem>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(&format!(
            "SELECT {QUARANTINE_COLUMNS} FROM quarantine_log WHERE restored = ?1 ORDER BY id DESC"
        ))?;
        let rows = stmt.query_map(params![IN_QUARANTINE], quarantine_item_from_row)?;
        rows.collect()
    }

    pub fn get_quarantine_item(&self, id: i64) -> Result<Option<QuarantineItem>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(&format!(
            "SELECT {QUARANTINE_COLUMNS} FROM quarantine_log WHERE id = ?1 AND restored = ?2"
        ))?;
        let mut rows = stmt.query(params![id, IN_QUARANTINE])?;
        match rows.next()? {
            Some(row) => Ok(Some(quarantine_item_from_row(row)?)),
            None => Ok(None),
        }
    }

    pub fn mark_restored(&self, id: i64) -> Result<()> {
        self.set_quarantine_state(id, RESTORED)
    }

    /// The entry stays in the log for history but is no longer listed.
    pub fn mark_deleted(&self, id: i64) -> Result<()> {
        self.set_quarantine_state(id, DELETED)
    }

    fn set_quarantine_state(&self, id: i64, state: i64) -> Result<()> {
        self.conn().execute(
            "UPDATE quarantine_log SET restored = ?1 WHERE id = ?2",
            params![state, id],
        )?;
        Ok(())
    }

    // ── Exceptions ─────────────────────────────────────────────────────
    pub fn add_exception(
        &self,
        sha256: Option<&str>,
        file_path: Option<&str>,
        file_name: &str,
        reason: Option<&str>,
    ) -> Result<i64> {
        let conn = self.conn();
        conn.execute(
            "INSERT INTO exceptions (sha256, file_path, file_name, reason) VALUES (?1, ?2, ?3, ?4)",
            params![sha256, file_path, file_name, reason],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn get_exceptions(&self) -> Result<Vec<ExceptionItem>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, sha256, file_path, file_name, reason, added_at
             FROM exceptions ORDER BY id DESC",
        )?;
        let rows = stmt.query_map([], exception_from_row)?;
        rows.collect()
    }

    pub fn remove_exception(&self, id: i64) -> Result<()> {
        self.conn()
            .execute("DELETE FROM exceptions WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn is_path_excepted(&self, path: &str) -> Result<bool> {
        self.exists(
            "SELECT EXISTS(SELECT 1 FROM exceptions WHERE file_path = ?1 COLLATE NOCASE)",
            path,
        )
    }

    pub fn is_hash_excepted(&self, sha256: &str) -> Result<bool> {
        self.exists(
            "SELECT EXISTS(SELECT 1 FROM exceptions WHERE sha256 = ?1 COLLATE NOCASE)",
            sha256,
        )
    }

    fn exists(&self, sql: &str, value: &str) -> Result<bool> {
        self.conn().query_row(sql, params![value], |row| row.get(0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signatures_are_case_insensitive() {
        let db = SignatureDb::open_in_memory().unwrap();
        db.add_signature("ABCDEF", "Test", 3).unwrap();
        assert_eq!(db.lookup("abcdef").unwrap(), Some(("Test".into(), 3)));
        assert_eq!(db.lookup("012345").unwrap(), None);
    }

    #[test]
    fn exceptions_match_paths_and_hashes_ignoring_case() {
        let db = SignatureDb::open_in_memory().unwrap();
        let id = db
            .add_exception(None, Some(r"C:\Tools\app.exe"), "app.exe", None)
            .unwrap();
        assert!(db.is_path_excepted(r"c:\tools\APP.EXE").unwrap());
        assert!(!db.is_hash_excepted("abc").unwrap());
        db.remove_exception(id).unwrap();
        assert!(!db.is_path_excepted(r"C:\Tools\app.exe").unwrap());

        db.add_exception(Some("ABC"), None, "x", None).unwrap();
        assert!(db.is_hash_excepted("abc").unwrap());
    }

    #[test]
    fn detections_exclude_clean_results() {
        let db = SignatureDb::open_in_memory().unwrap();
        db.log_scan("a", "1", "clean").unwrap();
        db.log_scan("b", "2", "malicious").unwrap();
        db.log_scan("c", "3", "suspicious").unwrap();
        assert_eq!(db.count_detections().unwrap(), 2);
        assert_eq!(db.detections_since(1).unwrap().len(), 2);
        assert_eq!(db.get_detections(0, 1).unwrap()[0].file_path, "c");
    }

    #[test]
    fn restored_and_deleted_items_are_no_longer_listed() {
        let db = SignatureDb::open_in_memory().unwrap();
        let kept = db.log_quarantine("1", "T", "a", "qa").unwrap();
        let restored = db.log_quarantine("2", "T", "b", "qb").unwrap();
        let deleted = db.log_quarantine("3", "T", "c", "qc").unwrap();
        db.mark_restored(restored).unwrap();
        db.mark_deleted(deleted).unwrap();

        let ids: Vec<i64> = db
            .get_quarantine_items()
            .unwrap()
            .iter()
            .map(|i| i.id)
            .collect();
        assert_eq!(ids, vec![kept]);
        assert!(db.get_quarantine_item(deleted).unwrap().is_none());
    }
}
