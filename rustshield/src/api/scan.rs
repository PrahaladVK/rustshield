// Starting, stopping and following scans.

use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

use super::{lock, AppState, SimpleOk};
use crate::db::Detection;
use crate::full_scan::{detect_drives, ScanJob, ScanProgress, ScanSummary};
use crate::watcher::resolve_watch_paths;

/// Special `path` values the app sends instead of a folder.
const QUICK_SCAN: &str = "__QUICK__";
const FULL_SCAN: &str = "__FULL__";

#[derive(Clone, Serialize, Default)]
pub struct ScanReport {
    pub engine_version: String,
    pub scan_path: String,
    pub files_scanned: usize,
    pub threats_found: usize,
    pub duration_secs: f64,
    pub cancelled: bool,
    pub detections: Vec<Detection>,
}

#[derive(Deserialize)]
pub struct ScanRequest {
    path: String,
}

#[derive(Serialize)]
struct ScanResponse {
    files_scanned: usize,
    threats_found: usize,
    cancelled: bool,
}

/// What a scan request covers.
struct ScanPlan {
    roots: Vec<String>,
    label: String,
    include_processes: bool,
}

/// Clears the scanning flag when dropped, even if the scan panics.
struct ScanGuard(Arc<AtomicBool>);

impl Drop for ScanGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

fn plan_scan(path: &str) -> Option<ScanPlan> {
    match path {
        FULL_SCAN => Some(ScanPlan {
            roots: detect_drives(),
            label: "Full system scan".into(),
            include_processes: false,
        }),
        QUICK_SCAN => {
            let mut roots = resolve_watch_paths();
            if let Ok(windows) = std::env::var("WINDIR") {
                let windows_temp = format!(r"{windows}\Temp");
                if Path::new(&windows_temp).exists() {
                    roots.push(windows_temp);
                }
            }
            Some(ScanPlan {
                roots,
                label: "Quick scan (folders + running processes)".into(),
                include_processes: true,
            })
        }
        custom if !custom.trim().is_empty() && Path::new(custom).exists() => Some(ScanPlan {
            roots: vec![custom.to_string()],
            label: custom.to_string(),
            include_processes: false,
        }),
        _ => None,
    }
}

fn job(state: &AppState) -> ScanJob {
    ScanJob {
        db: state.db.clone(),
        yara: state.yara.clone(),
        progress: state.progress.clone(),
        cancel: state.cancel.clone(),
    }
}

/// Runs the folder phase, then the running-processes phase if the plan asks
/// for it and the scan wasn't stopped. Blocks, so run it off the async runtime.
fn run_scan(job: ScanJob, plan: &ScanPlan, started: Instant) -> ScanSummary {
    let mut summary = job.scan_paths(&plan.roots);
    if plan.include_processes && !summary.cancelled {
        let (files, threats) = job.scan_running_processes(started);
        summary.files_scanned += files;
        summary.threats_found += threats;
        summary.cancelled = job.cancel.load(Ordering::Relaxed);
    }
    summary
}

pub async fn start(State(state): State<AppState>, Json(req): Json<ScanRequest>) -> Response {
    let Some(plan) = plan_scan(&req.path) else {
        return (StatusCode::BAD_REQUEST, "path does not exist").into_response();
    };
    if state
        .scanning
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return (StatusCode::CONFLICT, "a scan is already running").into_response();
    }
    let _guard = ScanGuard(state.scanning.clone());
    state.cancel.store(false, Ordering::Relaxed);
    log::info!("{} → {} location(s)", plan.label, plan.roots.len());

    let first_new_log_id = state.db.max_log_id().unwrap_or(0);
    let started = Instant::now();
    let job = job(&state);
    let (plan, summary) = match tokio::task::spawn_blocking(move || {
        let summary = run_scan(job, &plan, started);
        (plan, summary)
    })
    .await
    {
        Ok(done) => done,
        Err(e) => {
            log::error!("Scan task failed: {e}");
            lock(&state.progress).active = false;
            return (StatusCode::INTERNAL_SERVER_ERROR, "scan failed").into_response();
        }
    };

    let report = ScanReport {
        engine_version: format!("RustShield v{}", env!("CARGO_PKG_VERSION")),
        scan_path: plan.label,
        files_scanned: summary.files_scanned,
        threats_found: summary.threats_found,
        duration_secs: started.elapsed().as_secs_f64(),
        cancelled: summary.cancelled,
        detections: state
            .db
            .detections_since(first_new_log_id)
            .unwrap_or_default(),
    };
    *lock(&state.last_report) = Some(report);

    Json(ScanResponse {
        files_scanned: summary.files_scanned,
        threats_found: summary.threats_found,
        cancelled: summary.cancelled,
    })
    .into_response()
}

pub async fn cancel(State(state): State<AppState>) -> Json<SimpleOk> {
    state.cancel.store(true, Ordering::Relaxed);
    log::info!("Scan cancel requested");
    Json(SimpleOk { success: true })
}

pub async fn progress(State(state): State<AppState>) -> Json<ScanProgress> {
    Json(lock(&state.progress).clone())
}

pub async fn report(State(state): State<AppState>) -> Json<Option<ScanReport>> {
    Json(lock(&state.last_report).clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_requests_map_to_the_right_plan() {
        let full = plan_scan(FULL_SCAN).unwrap();
        assert!(!full.include_processes);
        assert_eq!(full.roots, detect_drives());

        let quick = plan_scan(QUICK_SCAN).unwrap();
        assert!(quick.include_processes);

        let here = std::env::temp_dir().to_string_lossy().to_string();
        let custom = plan_scan(&here).unwrap();
        assert_eq!(custom.roots, vec![here.clone()]);
        assert_eq!(custom.label, here);

        assert!(plan_scan("").is_none());
        assert!(plan_scan("   ").is_none());
        assert!(plan_scan(r"Z:\no\such\folder").is_none());
    }
}
