use axum::{
    extract::{Path, Query, Request, State},
    http::{header, HeaderValue, Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tower_http::cors::CorsLayer;

use crate::db::{ExceptionItem, QuarantineItem, SignatureDb};
use crate::full_scan::detect_drives;
use crate::full_scan::{lock, scan_paths, scan_running_processes, ScanProgress};
use crate::quarantine::{delete_file, restore_file};
use crate::watcher::{protection_enabled, resolve_watch_paths, set_protection};
use crate::yara_scanner::YaraEngine;

pub type SharedProgress = Arc<std::sync::Mutex<ScanProgress>>;
pub type SharedReport = Arc<std::sync::Mutex<Option<ScanReport>>>;
pub type SharedCancel = Arc<AtomicBool>;

#[derive(Clone)]
pub struct AppState {
    pub db: Arc<SignatureDb>,
    pub yara: Arc<YaraEngine>,
    pub progress: SharedProgress,
    pub last_report: SharedReport,
    pub cancel: SharedCancel,
    /// Set while a scan runs; claimed atomically so two scans can't start at once.
    pub scanning: Arc<AtomicBool>,
}

/// Origins allowed to call the API from a browser context: the packaged
/// Tauri app and the Vite dev server. Requests from any other web page are
/// refused, so a malicious site can't add exceptions or restore files.
pub const ALLOWED_ORIGINS: &[&str] = &[
    "tauri://localhost",
    "http://tauri.localhost",
    "https://tauri.localhost",
    "http://localhost:1420",
    "http://127.0.0.1:1420",
];

pub fn origin_allowed(origin: Option<&str>) -> bool {
    match origin {
        None => true, // not a browser request (curl, scripts, tests)
        Some(o) => ALLOWED_ORIGINS.iter().any(|a| a.eq_ignore_ascii_case(o)),
    }
}

async fn origin_guard(req: Request, next: Next) -> Response {
    let origin = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok());
    if !origin_allowed(origin) {
        log::warn!("Refused API request from origin {:?}", origin);
        return (StatusCode::FORBIDDEN, "origin not allowed").into_response();
    }
    next.run(req).await
}

/// Clears the scanning flag when dropped, even if the scan panics.
struct ScanGuard(Arc<AtomicBool>);
impl Drop for ScanGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

static STARTED: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
pub fn init_uptime() {
    STARTED.get_or_init(Instant::now);
}

// ── Report ─────────────────────────────────────────────────────────────
#[derive(Clone, Serialize, Default)]
pub struct ReportDetection {
    pub file_path: String,
    pub sha256: String,
    pub verdict: String,
    pub timestamp: String,
}
#[derive(Clone, Serialize, Default)]
pub struct ScanReport {
    pub engine_version: String,
    pub scan_path: String,
    pub files_scanned: usize,
    pub threats_found: usize,
    pub duration_secs: f64,
    pub cancelled: bool,
    pub detections: Vec<ReportDetection>,
}

// ── Response types ─────────────────────────────────────────────────────
#[derive(Serialize)]
struct StatusResponse {
    status: String,
    engine_version: &'static str,
    uptime_secs: u64,
    watch_paths: Vec<String>,
    drives: Vec<String>,
    yara_rule_files: usize,
    data_dir: String,
    protection_enabled: bool,
}

#[derive(Serialize, Deserialize)]
struct ProtectionState {
    enabled: bool,
}

#[derive(Deserialize)]
struct ScanRequest {
    path: String,
}
#[derive(Serialize)]
struct ScanResponse {
    files_scanned: usize,
    threats_found: usize,
    cancelled: bool,
}
#[derive(Serialize)]
struct Detection {
    file_path: String,
    sha256: String,
    verdict: String,
    timestamp: String,
}

#[derive(Deserialize)]
struct DetectionQuery {
    #[serde(default)]
    page: i64,
    #[serde(default = "dpp")]
    per_page: i64,
}
fn dpp() -> i64 {
    50
}

#[derive(Serialize)]
struct DetectionsResponse {
    items: Vec<Detection>,
    total: i64,
    page: i64,
    per_page: i64,
}
#[derive(Deserialize)]
struct RestoreRequest {
    id: i64,
    add_exception: bool,
}
#[derive(Serialize)]
struct RestoreResponse {
    success: bool,
    message: String,
    original_path: String,
}
#[derive(Deserialize)]
struct AddExceptionRequest {
    sha256: Option<String>,
    file_path: Option<String>,
    file_name: String,
    reason: Option<String>,
}
#[derive(Serialize)]
struct SimpleOk {
    success: bool,
}

// ── Handlers ───────────────────────────────────────────────────────────

async fn status_handler(State(s): State<AppState>) -> Json<StatusResponse> {
    let uptime = STARTED.get().map(|t| t.elapsed().as_secs()).unwrap_or(0);
    Json(StatusResponse {
        status: "running".into(),
        engine_version: env!("CARGO_PKG_VERSION"),
        uptime_secs: uptime,
        watch_paths: resolve_watch_paths(),
        drives: detect_drives(),
        yara_rule_files: s.yara.rule_files(),
        data_dir: crate::paths::data_dir().to_string_lossy().to_string(),
        protection_enabled: protection_enabled(),
    })
}

async fn protection_get_handler() -> Json<ProtectionState> {
    Json(ProtectionState {
        enabled: protection_enabled(),
    })
}

async fn protection_set_handler(Json(req): Json<ProtectionState>) -> Response {
    match set_protection(req.enabled) {
        Ok(()) => Json(ProtectionState {
            enabled: protection_enabled(),
        })
        .into_response(),
        Err(e) => {
            log::error!("Cannot save the protection setting: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not save the setting",
            )
                .into_response()
        }
    }
}

async fn progress_handler(State(s): State<AppState>) -> Json<ScanProgress> {
    Json(lock(&s.progress).clone())
}

async fn scan_handler(State(s): State<AppState>, Json(req): Json<ScanRequest>) -> Response {
    if s.scanning
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return (StatusCode::CONFLICT, "a scan is already running").into_response();
    }
    let _guard = ScanGuard(s.scanning.clone());
    s.cancel.store(false, Ordering::Relaxed);

    // ── Determine roots ──────────────────────────────────────────────
    let (roots, label, include_processes) = match req.path.as_str() {
        "__FULL__" => {
            let drives = detect_drives();
            log::info!("Full system scan → drives: {:?}", drives);
            (drives, "Full system scan".to_string(), false)
        }
        "__QUICK__" => {
            // Quick scan = watched user folders + running process executables
            let paths = resolve_watch_paths();
            // Also add Windows temp dir if not already in list
            let win_temp = std::env::var("WINDIR")
                .map(|w| format!("{}\\Temp", w))
                .unwrap_or_default();
            let mut all_paths = paths;
            if !win_temp.is_empty() && std::path::Path::new(&win_temp).exists() {
                all_paths.push(win_temp);
            }
            log::info!(
                "Quick scan → {} locations + running processes",
                all_paths.len()
            );
            (
                all_paths,
                "Quick scan (folders + running processes)".to_string(),
                true,
            )
        }
        other => {
            if other.trim().is_empty() || !std::path::Path::new(other).exists() {
                return (StatusCode::BAD_REQUEST, "path does not exist").into_response();
            }
            (vec![other.to_string()], other.to_string(), false)
        }
    };

    let id_before = s.db.max_log_id().unwrap_or(0);
    let scan_start = Instant::now();

    // ── Phase 1: directory / file scan ──────────────────────────────
    let (db1, yara1, prog1, cancel1) = (
        s.db.clone(),
        s.yara.clone(),
        s.progress.clone(),
        s.cancel.clone(),
    );
    let roots_clone = roots.clone();
    let mut summary = match tokio::task::spawn_blocking(move || {
        scan_paths(&roots_clone, db1, yara1, prog1, cancel1)
    })
    .await
    {
        Ok(summary) => summary,
        Err(e) => {
            log::error!("Scan task failed: {}", e);
            lock(&s.progress).active = false;
            return (StatusCode::INTERNAL_SERVER_ERROR, "scan failed").into_response();
        }
    };

    // ── Phase 2: running process scan (Quick scan only) ─────────────
    if include_processes && !s.cancel.load(Ordering::Relaxed) {
        let (db2, yara2, prog2, cancel2) = (
            s.db.clone(),
            s.yara.clone(),
            s.progress.clone(),
            s.cancel.clone(),
        );
        let started_copy = scan_start;
        let proc_result = tokio::task::spawn_blocking(move || {
            // Re-mark as active for the process phase
            {
                let mut p = lock(&prog2);
                p.active = true;
            }
            let result = scan_running_processes(db2, yara2, prog2.clone(), cancel2, started_copy);
            {
                let mut p = lock(&prog2);
                p.active = false;
            }
            result
        })
        .await;

        match proc_result {
            Ok((proc_files, proc_threats)) => {
                summary.files_scanned += proc_files;
                summary.threats_found += proc_threats;
            }
            Err(e) => {
                log::error!("Process scan task failed: {}", e);
                lock(&s.progress).active = false;
            }
        }
        summary.cancelled = s.cancel.load(Ordering::Relaxed);
    }

    let duration = scan_start.elapsed().as_secs_f64();
    let dets = s.db.detections_since(id_before).unwrap_or_default();
    let report = ScanReport {
        engine_version: format!("RustShield v{}", env!("CARGO_PKG_VERSION")),
        scan_path: label,
        files_scanned: summary.files_scanned,
        threats_found: summary.threats_found,
        duration_secs: duration,
        cancelled: summary.cancelled,
        detections: dets
            .into_iter()
            .map(|(fp, h, v, ts)| ReportDetection {
                file_path: fp,
                sha256: h,
                verdict: v,
                timestamp: ts,
            })
            .collect(),
    };
    *s.last_report.lock().unwrap_or_else(|e| e.into_inner()) = Some(report);

    Json(ScanResponse {
        files_scanned: summary.files_scanned,
        threats_found: summary.threats_found,
        cancelled: summary.cancelled,
    })
    .into_response()
}

async fn cancel_scan_handler(State(s): State<AppState>) -> Json<SimpleOk> {
    s.cancel.store(true, Ordering::Relaxed);
    log::info!("Scan cancel requested");
    Json(SimpleOk { success: true })
}

async fn report_handler(State(s): State<AppState>) -> Json<Option<ScanReport>> {
    Json(
        s.last_report
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone(),
    )
}

async fn detections_handler(
    State(s): State<AppState>,
    Query(q): Query<DetectionQuery>,
) -> Json<DetectionsResponse> {
    let pp = q.per_page.clamp(1, 200);
    let page = q.page.max(0);
    let items =
        s.db.get_detections(page, pp)
            .unwrap_or_default()
            .into_iter()
            .map(|(fp, h, v, ts)| Detection {
                file_path: fp,
                sha256: h,
                verdict: v,
                timestamp: ts,
            })
            .collect();
    let total = s.db.count_detections().unwrap_or(0);
    Json(DetectionsResponse {
        items,
        total,
        page,
        per_page: pp,
    })
}

async fn quarantine_list_handler(State(s): State<AppState>) -> Json<Vec<QuarantineItem>> {
    Json(s.db.get_quarantine_items().unwrap_or_default())
}

async fn restore_handler(
    State(s): State<AppState>,
    Json(req): Json<RestoreRequest>,
) -> Json<RestoreResponse> {
    let item = s.db.get_quarantine_item(req.id).unwrap_or(None);
    match restore_file(req.id, &s.db) {
        Ok(original_path) => {
            if req.add_exception {
                if let Some(ref it) = item {
                    let fname = std::path::Path::new(&it.original_path)
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_else(|| it.original_path.clone());
                    let _ = s.db.add_exception(
                        Some(&it.sha256),
                        Some(&it.original_path),
                        &fname,
                        Some("User restored from quarantine"),
                    );
                }
            }
            Json(RestoreResponse {
                success: true,
                message: "File restored successfully".into(),
                original_path,
            })
        }
        Err(e) => Json(RestoreResponse {
            success: false,
            message: e.to_string(),
            original_path: String::new(),
        }),
    }
}

async fn quarantine_delete_handler(
    State(s): State<AppState>,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    match delete_file(id, &s.db) {
        Ok(()) => Json(serde_json::json!({ "deleted": true })).into_response(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            (StatusCode::NOT_FOUND, "not in quarantine").into_response()
        }
        Err(e) => {
            log::error!("Delete from quarantine failed: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not delete the file",
            )
                .into_response()
        }
    }
}

async fn exceptions_list_handler(State(s): State<AppState>) -> Json<Vec<ExceptionItem>> {
    Json(s.db.get_exceptions().unwrap_or_default())
}

async fn add_exception_handler(
    State(s): State<AppState>,
    Json(req): Json<AddExceptionRequest>,
) -> Json<SimpleOk> {
    let has = |v: &Option<String>| v.as_deref().map(|x| !x.trim().is_empty()).unwrap_or(false);
    if !has(&req.sha256) && !has(&req.file_path) {
        return Json(SimpleOk { success: false });
    }
    let ok =
        s.db.add_exception(
            req.sha256.as_deref(),
            req.file_path.as_deref(),
            &req.file_name,
            req.reason.as_deref(),
        )
        .is_ok();
    Json(SimpleOk { success: ok })
}

async fn remove_exception_handler(
    State(s): State<AppState>,
    Path(id): Path<i64>,
) -> Json<SimpleOk> {
    let ok = s.db.remove_exception(id).is_ok();
    Json(SimpleOk { success: ok })
}

pub fn build_router(state: AppState) -> Router {
    let origins: Vec<HeaderValue> = ALLOWED_ORIGINS
        .iter()
        .map(|o| HeaderValue::from_static(o))
        .collect();
    let cors = CorsLayer::new()
        .allow_origin(origins)
        .allow_methods([Method::GET, Method::POST, Method::DELETE])
        .allow_headers([header::CONTENT_TYPE]);
    Router::new()
        .route("/status", get(status_handler))
        .route(
            "/protection",
            get(protection_get_handler).post(protection_set_handler),
        )
        .route("/scan", post(scan_handler))
        .route("/scan/cancel", post(cancel_scan_handler))
        .route("/scan/progress", get(progress_handler))
        .route("/scan/report", get(report_handler))
        .route("/detections", get(detections_handler))
        .route("/quarantine", get(quarantine_list_handler))
        .route("/quarantine/restore", post(restore_handler))
        .route("/quarantine/:id", delete(quarantine_delete_handler))
        .route(
            "/exceptions",
            get(exceptions_list_handler).post(add_exception_handler),
        )
        .route("/exceptions/:id", delete(remove_exception_handler))
        .layer(middleware::from_fn(origin_guard))
        .layer(cors)
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_app_origins_are_allowed() {
        assert!(origin_allowed(None));
        assert!(origin_allowed(Some("http://tauri.localhost")));
        assert!(origin_allowed(Some("tauri://localhost")));
        assert!(origin_allowed(Some("http://localhost:1420")));
        assert!(!origin_allowed(Some("https://evil.example")));
        assert!(!origin_allowed(Some("http://localhost:8080")));
        assert!(!origin_allowed(Some("null")));
    }
}
