use axum::extract::{Path, Request, State};
use axum::http::{HeaderValue, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{Value, json};

use super::Download;
use crate::account::ClientAddress;
use crate::app::AppState;
use crate::error::{ApiError, ApiResult};

pub fn api(app: &AppState) -> Router<AppState> {
    let limited = middleware::from_fn_with_state(app.clone(), limit_enroll_lookups);
    Router::new().route("/enroll/{token}", get(enrollment).route_layer(limited))
}

/// The files behind a link. Its page is part of the UI.
pub fn downloads(app: &AppState) -> Router<AppState> {
    let limited = middleware::from_fn_with_state(app.clone(), limit_enroll_lookups);
    Router::new()
        .route(
            "/enroll/{token}/profile.mobileconfig",
            get(download_profile).route_layer(limited.clone()),
        )
        .route("/enroll/{token}/device.p12", get(download_p12).route_layer(limited))
}

/// These routes look up a token for anyone, without a certificate.
async fn limit_enroll_lookups(
    State(app): State<AppState>,
    ClientAddress(address): ClientAddress,
    req: Request,
    next: Next,
) -> Response {
    if app.enroll_lookups.hit(address) {
        return next.run(req).await;
    }
    let refused = ApiError::TooManyRequests("too many requests, try again in a minute".into());
    ([(header::RETRY_AFTER, "60")], refused).into_response()
}

async fn enrollment(
    State(app): State<AppState>,
    Path(token): Path<String>,
) -> ApiResult<Json<Value>> {
    let (device_name, expires_at) = app.enrollment_info(&token).await.ok_or(ApiError::NotFound)?;
    Ok(Json(json!({
        "device_name": device_name,
        "expires_at": expires_at.format(&time::format_description::well_known::Rfc3339).map_err(|e| ApiError::Internal(e.into()))?,
    })))
}

fn attachment(bytes: Vec<u8>, content_type: &'static str, name: &str, extension: &str) -> Response {
    let stem: String = name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '-' })
        .collect();
    let safe = format!("{stem}.{extension}");
    let mut resp = bytes.into_response();
    let headers = resp.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(value) = HeaderValue::from_str(&format!("attachment; filename=\"{safe}\"")) {
        headers.insert(header::CONTENT_DISPOSITION, value);
    }
    resp
}

async fn download_profile(
    State(app): State<AppState>,
    Path(token): Path<String>,
) -> ApiResult<Response> {
    let (bytes, name) = app.download(&token, &Download::Profile).await?;
    Ok(attachment(bytes, "application/x-apple-aspen-config", &name, "mobileconfig"))
}

async fn download_p12(
    State(app): State<AppState>,
    Path(token): Path<String>,
) -> ApiResult<Response> {
    let (bytes, name) = app.download(&token, &Download::Pkcs12).await?;
    Ok(attachment(bytes, "application/x-pkcs12", &name, "p12"))
}
