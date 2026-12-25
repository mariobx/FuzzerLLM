use axum::{
    body::Body,
    http::{header, StatusCode, Uri},
    response::{IntoResponse, Response},
};
use rust_embed::RustEmbed;

#[derive(RustEmbed)]
#[folder = "../../web/dist"]
struct WebAssets;

const SECURITY_HEADERS: &[(header::HeaderName, &str)] = &[
    (
        header::CONTENT_SECURITY_POLICY,
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self' ws: wss:; img-src 'self' data:; font-src 'self' data:;",
    ),
    (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
    (header::X_FRAME_OPTIONS, "DENY"),
    (header::REFERRER_POLICY, "no-referrer"),
];

pub async fn static_asset_handler(uri: Uri) -> Response {
    let mut path = uri.path().to_string();
    if let Some(stripped) = path.strip_prefix('/') {
        path = stripped.to_string();
    }
    if path.is_empty() {
        path = "index.html".to_string();
    }

    if path.contains("..") || path.contains('\\') {
        return StatusCode::BAD_REQUEST.into_response();
    }

    let served_path = if WebAssets::get(&path).is_some() {
        path
    } else if path.starts_with("api/") || path.starts_with("ws") {
        return StatusCode::NOT_FOUND.into_response();
    } else if WebAssets::get("index.html").is_some() {
        "index.html".to_string()
    } else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let content_type = mime_guess::from_path(&served_path)
        .first_or_octet_stream()
        .to_string();

    let mut response = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type);

    for (name, value) in SECURITY_HEADERS {
        response = response.header(name.clone(), *value);
    }

    match WebAssets::get(&served_path) {
        Some(asset) => response
            .body(Body::from(asset.data.into_owned()))
            .unwrap(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}
