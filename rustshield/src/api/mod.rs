// The local HTTP API the desktop app talks to, on 127.0.0.1:7878.

mod library;
mod scan;

use axum::{
    extract::{Request, State},
    http::{header, HeaderValue, Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;
use tower_http::cors::CorsLayer;

use crate::db::SignatureDb;
use crate::full_scan::{detect_drives, ScanProgress};
use crate::watcher::{protection_enabled, resolve_watch_paths, set_protection};
use crate::yara_scanner::YaraEngine;

pub use scan::ScanReport;

#[derive(Clone)]
pub struct AppState {
    pub db: Arc<SignatureDb>,
    pub yara: Arc<YaraEngine>,
    pub progress: Arc<Mutex<ScanProgress>>,
    pub last_report: Arc<Mutex<Option<ScanReport>>>,
    pub cancel: Arc<AtomicBool>,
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
        log::warn!("Refused API request from origin {origin:?}");
        return (StatusCode::FORBIDDEN, "origin not allowed").into_response();
    }
    next.run(req).await
}

static STARTED: OnceLock<Instant> = OnceLock::new();

pub fn init_uptime() {
    STARTED.get_or_init(Instant::now);
}

/// Locks shared state, recovering it if a thread panicked while holding it.
fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

#[derive(Serialize)]
struct StatusResponse {
    status: &'static str,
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

#[derive(Serialize)]
struct SimpleOk {
    success: bool,
}

async fn status_handler(State(state): State<AppState>) -> Json<StatusResponse> {
    Json(StatusResponse {
        status: "running",
        engine_version: env!("CARGO_PKG_VERSION"),
        uptime_secs: STARTED.get().map_or(0, |t| t.elapsed().as_secs()),
        watch_paths: resolve_watch_paths(),
        drives: detect_drives(),
        yara_rule_files: state.yara.rule_files(),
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
            log::error!("Cannot save the protection setting: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not save the setting",
            )
                .into_response()
        }
    }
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
        .route("/scan", post(scan::start))
        .route("/scan/cancel", post(scan::cancel))
        .route("/scan/progress", get(scan::progress))
        .route("/scan/report", get(scan::report))
        .route("/detections", get(library::detections))
        .route("/quarantine", get(library::quarantine_list))
        .route("/quarantine/restore", post(library::restore))
        .route("/quarantine/:id", delete(library::quarantine_delete))
        .route(
            "/exceptions",
            get(library::exceptions_list).post(library::add_exception),
        )
        .route("/exceptions/:id", delete(library::remove_exception))
        .layer(middleware::from_fn(origin_guard))
        .layer(cors)
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{to_bytes, Body};
    use tower::ServiceExt;

    fn test_state() -> AppState {
        AppState {
            db: Arc::new(SignatureDb::open_in_memory().unwrap()),
            yara: YaraEngine::load(None).unwrap(),
            progress: Default::default(),
            last_report: Default::default(),
            cancel: Default::default(),
            scanning: Default::default(),
        }
    }

    async fn call(
        router: Router,
        method: &str,
        uri: &str,
        origin: Option<&str>,
    ) -> (StatusCode, serde_json::Value) {
        let mut request = Request::builder().method(method).uri(uri);
        if let Some(origin) = origin {
            request = request.header(header::ORIGIN, origin);
        }
        let response = router
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (status, serde_json::from_slice(&body).unwrap_or_default())
    }

    fn keys(value: &serde_json::Value) -> Vec<&str> {
        let mut keys: Vec<&str> = value
            .as_object()
            .unwrap()
            .keys()
            .map(|k| k.as_str())
            .collect();
        keys.sort();
        keys
    }

    // The desktop app reads these field names; changing them breaks it.
    #[tokio::test]
    async fn responses_keep_the_fields_the_app_reads() {
        let state = test_state();
        state
            .db
            .log_scan(r"C:\x\bad.exe", "abc", "malicious")
            .unwrap();
        state
            .db
            .log_quarantine("abc", "Test", r"C:\x\bad.exe", r"C:\q\1.rsq")
            .unwrap();
        let router = build_router(state);

        let (status, body) = call(router.clone(), "GET", "/status", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            keys(&body),
            [
                "data_dir",
                "drives",
                "engine_version",
                "protection_enabled",
                "status",
                "uptime_secs",
                "watch_paths",
                "yara_rule_files"
            ]
        );

        let (_, body) = call(
            router.clone(),
            "GET",
            "/detections?page=0&per_page=10",
            None,
        )
        .await;
        assert_eq!(keys(&body), ["items", "page", "per_page", "total"]);
        assert_eq!(
            keys(&body["items"][0]),
            ["file_path", "sha256", "timestamp", "verdict"]
        );
        assert_eq!(body["total"], 1);

        let (_, body) = call(router.clone(), "GET", "/quarantine", None).await;
        assert_eq!(
            keys(&body[0]),
            [
                "id",
                "original_path",
                "quarantine_path",
                "quarantined_at",
                "sha256",
                "threat_name"
            ]
        );

        let (_, body) = call(router.clone(), "GET", "/scan/progress", None).await;
        assert_eq!(
            keys(&body),
            [
                "active",
                "cancelled",
                "current_file",
                "current_root",
                "current_root_index",
                "elapsed_secs",
                "files_scanned",
                "phase",
                "threats_found",
                "total_roots"
            ]
        );

        let (_, body) = call(router.clone(), "GET", "/scan/report", None).await;
        assert!(body.is_null(), "no report before the first scan");

        let (status, _) = call(router, "GET", "/status", Some("https://evil.example")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_folder_scan_reports_what_it_found() {
        // A review-level match: logged and reported, but not quarantined, so
        // the test doesn't touch the real quarantine folder.
        let dir = std::env::temp_dir().join(format!("rs_api_scan_{}", std::process::id()));
        let rules = dir.join("rules");
        let files = dir.join("files");
        std::fs::create_dir_all(&rules).unwrap();
        std::fs::create_dir_all(&files).unwrap();
        std::fs::write(
            rules.join("test.yar"),
            r#"rule Test_Review { meta: severity = 3 strings: $a = "RUSTSHIELD-API-TEST" condition: $a }"#,
        )
        .unwrap();
        std::fs::write(files.join("odd.bin"), b"xx RUSTSHIELD-API-TEST xx").unwrap();
        std::fs::write(files.join("notes.txt"), b"nothing to see").unwrap();

        let mut state = test_state();
        state.yara = YaraEngine::load(Some(&rules)).unwrap();
        let router = build_router(state);

        let request = Request::builder()
            .method("POST")
            .uri("/scan")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::json!({ "path": files.to_string_lossy() }).to_string(),
            ))
            .unwrap();
        let response = router.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let result: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            keys(&result),
            ["cancelled", "files_scanned", "threats_found"]
        );
        assert_eq!(result["files_scanned"], 2);
        assert_eq!(result["threats_found"], 0);

        let (_, report) = call(router, "GET", "/scan/report", None).await;
        assert_eq!(
            keys(&report),
            [
                "cancelled",
                "detections",
                "duration_secs",
                "engine_version",
                "files_scanned",
                "scan_path",
                "threats_found"
            ]
        );
        assert_eq!(report["detections"].as_array().unwrap().len(), 1);
        assert_eq!(report["detections"][0]["verdict"], "suspicious");
        assert!(
            files.join("odd.bin").exists(),
            "review-level files stay in place"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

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
