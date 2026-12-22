use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::Deserialize;
use uuid::Uuid;

use crate::account::Admin;
use crate::app::AppState;
use crate::apps::Caller;
use crate::error::ApiResult;

pub fn api() -> Router<AppState> {
    Router::new()
        .route("/devices", get(devices).post(create_device))
        .route("/devices/{id}", delete(delete_device).patch(patch_device))
        .route("/devices/{id}/rotate", post(rotate))
        .route("/devices/{id}/enrollment", post(new_enrollment))
        .route("/devices/{id}/revoke", post(revoke))
}

async fn devices(State(app): State<AppState>, _: Admin) -> impl IntoResponse {
    Json(app.devices())
}

#[derive(Deserialize)]
struct NewDevice {
    name: String,
    #[serde(default)]
    owner: String,
    #[serde(default)]
    groups: Vec<String>,
    validity_days: Option<u32>,
}

async fn create_device(
    State(app): State<AppState>,
    _: Admin,
    Json(body): Json<NewDevice>,
) -> ApiResult<impl IntoResponse> {
    let created =
        app.create_device(&body.name, &body.owner, &body.groups, body.validity_days).await?;
    Ok((StatusCode::CREATED, Json(created)))
}

#[derive(Deserialize, Default)]
struct Rotate {
    validity_days: Option<u32>,
}

async fn rotate(
    State(app): State<AppState>,
    _: Admin,
    Path(id): Path<Uuid>,
    body: Option<Json<Rotate>>,
) -> ApiResult<impl IntoResponse> {
    let body = body.map(|b| b.0).unwrap_or_default();
    Ok(Json(app.rotate(id, body.validity_days).await?))
}

async fn new_enrollment(
    State(app): State<AppState>,
    _: Admin,
    Path(id): Path<Uuid>,
) -> ApiResult<impl IntoResponse> {
    Ok(Json(app.new_enrollment(id).await?))
}

async fn revoke(
    State(app): State<AppState>,
    _: Admin,
    Path(id): Path<Uuid>,
) -> ApiResult<impl IntoResponse> {
    Ok(Json(app.revoke_device(id).await?))
}

async fn delete_device(
    State(app): State<AppState>,
    _: Admin,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    app.delete_device(id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct DevicePatch {
    groups: Vec<String>,
    #[serde(default)]
    confirm_lockout: bool,
}

async fn patch_device(
    State(app): State<AppState>,
    _: Admin,
    caller: Caller,
    Path(id): Path<Uuid>,
    Json(body): Json<DevicePatch>,
) -> ApiResult<impl IntoResponse> {
    Ok(Json(app.set_device_groups(&caller, body.confirm_lockout, id, &body.groups).await?))
}
