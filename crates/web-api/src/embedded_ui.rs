//! Compile-time embedded Web UI asset server generated via `build.rs` (`include_bytes!`).

use axum::Json;
use axum::http::{StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};

mod assets {
    include!(concat!(env!("OUT_DIR"), "/embedded_ui.rs"));
}

/// Serves embedded `web-ui` assets with SPA fallback to `index.html` and JSON 404 for `/api/*`.
pub async fn serve_embedded_ui(uri: Uri) -> Response {
    let raw_path = uri.path().trim_start_matches('/');
    if raw_path == "api" || raw_path.starts_with("api/") {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "API endpoint not found" })),
        )
            .into_response();
    }

    let lookup = if raw_path.is_empty() {
        "index.html"
    } else {
        raw_path
    };

    if let Some((mime, bytes)) = assets::get_embedded_asset(lookup) {
        return asset_response(lookup, mime, bytes);
    }

    // Client-side SPA route fallback for paths without file extensions.
    if !lookup.contains('.')
        && let Some((mime, bytes)) = assets::get_embedded_asset("index.html")
    {
        return asset_response("index.html", mime, bytes);
    }

    (
        StatusCode::NOT_FOUND,
        Json(serde_json::json!({ "error": "Asset not found" })),
    )
        .into_response()
}

fn asset_response(path: &str, mime: &'static str, bytes: &'static [u8]) -> Response {
    let cache = if path == "index.html" {
        "no-cache"
    } else {
        "public, max-age=3600"
    };
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, mime),
            (header::CACHE_CONTROL, cache),
        ],
        bytes,
    )
        .into_response()
}
