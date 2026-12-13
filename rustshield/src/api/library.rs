// What RustShield has found and kept: detections, quarantine and trusted files.

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde::{Deserialize, Serialize};

use super::{AppState, SimpleOk};
use crate::db::{Detection, ExceptionItem, QuarantineItem};
use crate::quarantine::{delete_file, restore_file};

const DEFAULT_PAGE_SIZE: i64 = 50;
const MAX_PAGE_SIZE: i64 = 200;

fn default_page_size() -> i64 {
    DEFAULT_PAGE_SIZE
}

#[derive(Deserialize)]
pub struct DetectionQuery {
    #[serde(default)]
    page: i64,
    #[serde(default = "default_page_size")]
    per_page: i64,
}

#[derive(Serialize)]
pub struct DetectionsResponse {
    items: Vec<Detection>,
    total: i64,
    page: i64,
    per_page: i64,
}

#[derive(Deserialize)]
pub struct RestoreRequest {
    id: i64,
    /// Also trust the file, so it isn't flagged again.
    add_exception: bool,
}

#[derive(Serialize)]
pub struct RestoreResponse {
    success: bool,
    message: String,
    original_path: String,
}

#[derive(Deserialize)]
pub struct AddExceptionRequest {
    sha256: Option<String>,
    file_path: Option<String>,
    file_name: String,
    reason: Option<String>,
}

pub async fn detections(
    State(state): State<AppState>,
    Query(query): Query<DetectionQuery>,
) -> Json<DetectionsResponse> {
    let per_page = query.per_page.clamp(1, MAX_PAGE_SIZE);
    let page = query.page.max(0);
    Json(DetectionsResponse {
        items: state.db.get_detections(page, per_page).unwrap_or_default(),
        total: state.db.count_detections().unwrap_or(0),
        page,
        per_page,
    })
}

pub async fn quarantine_list(State(state): State<AppState>) -> Json<Vec<QuarantineItem>> {
    Json(state.db.get_quarantine_items().unwrap_or_default())
}

fn file_name_of(path: &str) -> String {
    std::path::Path::new(path)
        .file_name()
        .map_or_else(|| path.to_string(), |n| n.to_string_lossy().to_string())
}

pub async fn restore(
    State(state): State<AppState>,
    Json(req): Json<RestoreRequest>,
) -> Json<RestoreResponse> {
    // Read before restoring: the entry is no longer listed afterwards.
    let item = state.db.get_quarantine_item(req.id).unwrap_or(None);
    let original_path = match restore_file(req.id, &state.db) {
        Ok(path) => path,
        Err(e) => {
            return Json(RestoreResponse {
                success: false,
                message: e.to_string(),
                original_path: String::new(),
            })
        }
    };
    if let (true, Some(item)) = (req.add_exception, item) {
        let trusted = state.db.add_exception(
            Some(&item.sha256),
            Some(&item.original_path),
            &file_name_of(&item.original_path),
            Some("User restored from quarantine"),
        );
        if let Err(e) = trusted {
            log::warn!(
                "Restored {} but could not trust it: {e}",
                item.original_path
            );
        }
    }
    Json(RestoreResponse {
        success: true,
        message: "File restored successfully".into(),
        original_path,
    })
}

pub async fn quarantine_delete(State(state): State<AppState>, Path(id): Path<i64>) -> Response {
    match delete_file(id, &state.db) {
        Ok(()) => Json(serde_json::json!({ "deleted": true })).into_response(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            (StatusCode::NOT_FOUND, "not in quarantine").into_response()
        }
        Err(e) => {
            log::error!("Delete from quarantine failed: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not delete the file",
            )
                .into_response()
        }
    }
}

pub async fn exceptions_list(State(state): State<AppState>) -> Json<Vec<ExceptionItem>> {
    Json(state.db.get_exceptions().unwrap_or_default())
}

fn is_present(value: &Option<String>) -> bool {
    value.as_deref().is_some_and(|v| !v.trim().is_empty())
}

pub async fn add_exception(
    State(state): State<AppState>,
    Json(req): Json<AddExceptionRequest>,
) -> Json<SimpleOk> {
    // An exception needs something to match on.
    if !is_present(&req.sha256) && !is_present(&req.file_path) {
        return Json(SimpleOk { success: false });
    }
    let added = state.db.add_exception(
        req.sha256.as_deref(),
        req.file_path.as_deref(),
        &req.file_name,
        req.reason.as_deref(),
    );
    Json(SimpleOk {
        success: added.is_ok(),
    })
}

pub async fn remove_exception(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> Json<SimpleOk> {
    Json(SimpleOk {
        success: state.db.remove_exception(id).is_ok(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_names_come_from_the_last_path_part() {
        assert_eq!(file_name_of(r"C:\Users\a\Downloads\setup.exe"), "setup.exe");
        assert_eq!(file_name_of("plain.txt"), "plain.txt");
    }

    #[test]
    fn blank_values_do_not_count_as_present() {
        assert!(is_present(&Some("abc".into())));
        assert!(!is_present(&Some("  ".into())));
        assert!(!is_present(&None));
    }
}
