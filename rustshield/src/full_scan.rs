// On-demand scans: walks folders (or single files) and the executables of
// running processes, keeping the progress the app polls up to date.

use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;
use walkdir::WalkDir;

use crate::db::SignatureDb;
use crate::paths;
use crate::protect;
use crate::scanner::Verdict;
use crate::yara_scanner::YaraEngine;

/// Progress is published every this many files, not on every file.
const PROGRESS_EVERY: usize = 5;

/// Every Windows drive letter that exists on this PC, e.g. `C:\`.
pub fn detect_drives() -> Vec<String> {
    (b'A'..=b'Z')
        .map(|letter| format!("{}:\\", letter as char))
        .filter(|drive| Path::new(drive).exists())
        .collect()
}

#[derive(Default, Clone, Serialize)]
pub struct ScanProgress {
    pub active: bool,
    pub cancelled: bool,
    /// "dirs" during the folder walk, "processes" while checking running programs.
    pub phase: String,
    pub current_file: String,
    pub current_root: String,
    pub current_root_index: usize,
    pub total_roots: usize,
    pub files_scanned: usize,
    pub threats_found: usize,
    pub elapsed_secs: u64,
}

pub struct ScanSummary {
    pub files_scanned: usize,
    pub threats_found: usize,
    pub cancelled: bool,
}

/// Lock the shared progress, recovering it if a scan thread panicked.
pub fn lock(progress: &Mutex<ScanProgress>) -> MutexGuard<'_, ScanProgress> {
    progress.lock().unwrap_or_else(|e| e.into_inner())
}

#[derive(Default, Clone, Copy)]
struct Tally {
    files: usize,
    threats: usize,
}

/// What a scan needs, shared by its phases.
pub struct ScanJob {
    pub db: Arc<SignatureDb>,
    pub yara: Arc<YaraEngine>,
    pub progress: Arc<Mutex<ScanProgress>>,
    pub cancel: Arc<AtomicBool>,
}

impl ScanJob {
    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    /// Checks one file and counts it. Empty files and RustShield's own files
    /// are skipped without counting.
    fn check(&self, path: &Path, tally: &mut Tally) {
        if paths::is_internal(path) || path.metadata().is_ok_and(|m| m.len() == 0) {
            return;
        }
        tally.files += 1;
        if let Some(Verdict::Malicious(_)) = protect::check_file(path, &self.db, &self.yara) {
            tally.threats += 1;
        }
    }

    fn publish(&self, tally: Tally, base: Tally, started: Instant, current_file: &Path) {
        let mut progress = lock(&self.progress);
        progress.files_scanned = base.files + tally.files;
        progress.threats_found = base.threats + tally.threats;
        progress.elapsed_secs = started.elapsed().as_secs();
        progress.current_file = current_file.to_string_lossy().to_string();
    }

    /// Checks each path in turn, publishing progress as it goes. Stops early
    /// if the scan is cancelled.
    fn check_all(
        &self,
        files: impl Iterator<Item = PathBuf>,
        tally: &mut Tally,
        base: Tally,
        started: Instant,
    ) {
        for path in files {
            if self.cancelled() {
                return;
            }
            self.check(&path, tally);
            if tally.files.is_multiple_of(PROGRESS_EVERY) {
                self.publish(*tally, base, started, &path);
            }
        }
    }

    /// Phase 1: every file under each root. A root may also be a single file.
    pub fn scan_paths(&self, roots: &[String]) -> ScanSummary {
        let started = Instant::now();
        *lock(&self.progress) = ScanProgress {
            active: true,
            phase: "dirs".into(),
            total_roots: roots.len(),
            ..Default::default()
        };
        log::info!("Scan started → {} location(s)", roots.len());

        let mut tally = Tally::default();
        for (index, root) in roots.iter().enumerate() {
            if self.cancelled() {
                break;
            }
            log::info!("Scanning [{}/{}]: {}", index + 1, roots.len(), root);
            {
                let mut progress = lock(&self.progress);
                progress.current_root = root.clone();
                progress.current_root_index = index + 1;
            }
            let files = WalkDir::new(root)
                .into_iter()
                .filter_entry(|entry| !paths::is_internal(entry.path()))
                .filter_map(Result::ok)
                .filter(|entry| entry.file_type().is_file())
                .map(|entry| entry.into_path());
            self.check_all(files, &mut tally, Tally::default(), started);
        }
        self.finish(tally, started)
    }

    /// Phase 2 (quick scan): the executables of running processes. Adds to
    /// the counts already shown from phase 1; returns only this phase's.
    pub fn scan_running_processes(&self, started: Instant) -> (usize, usize) {
        let executables = crate::process_scan::get_running_executables();
        let base = {
            let mut progress = lock(&self.progress);
            progress.active = true;
            progress.phase = "processes".into();
            progress.current_root =
                format!("Running processes ({} executables)", executables.len());
            progress.current_root_index = 0;
            progress.total_roots = 0; // the app hides the per-folder count
            Tally {
                files: progress.files_scanned,
                threats: progress.threats_found,
            }
        };

        let mut tally = Tally::default();
        self.check_all(
            executables.into_iter().map(PathBuf::from),
            &mut tally,
            base,
            started,
        );

        self.publish(tally, base, started, Path::new(""));
        let mut progress = lock(&self.progress);
        progress.active = false;
        progress.cancelled = self.cancelled();
        (tally.files, tally.threats)
    }

    fn finish(&self, tally: Tally, started: Instant) -> ScanSummary {
        let cancelled = self.cancelled();
        let elapsed = started.elapsed();
        {
            let mut progress = lock(&self.progress);
            progress.active = false;
            progress.cancelled = cancelled;
            progress.files_scanned = tally.files;
            progress.threats_found = tally.threats;
            progress.elapsed_secs = elapsed.as_secs();
            progress.current_file.clear();
        }

        let secs = elapsed.as_secs_f32();
        if cancelled {
            log::info!(
                "Scan cancelled — {} files, {} threat(s) ({secs:.1}s)",
                tally.files,
                tally.threats
            );
        } else if tally.threats == 0 {
            log::info!(
                "Scan complete — {} files, no threats ({secs:.1}s)",
                tally.files
            );
        } else {
            log::warn!(
                "Scan complete — {} files, {} THREAT(S) quarantined ({secs:.1}s)",
                tally.files,
                tally.threats
            );
        }

        ScanSummary {
            files_scanned: tally.files,
            threats_found: tally.threats,
            cancelled,
        }
    }
}
