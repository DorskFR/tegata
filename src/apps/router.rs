use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{delete, get, put};
use axum::{Json, Router};
use serde::Deserialize;

use super::Caller;
use crate::app::AppState;
use crate::auth::Admin;
use crate::error::ApiResult;

pub fn api() -> Router<AppState> {
    Router::new()
        .route("/groups", get(groups))
        .route("/apps", get(apps).post(add_app).put(set_app_rules))
        .route("/apps/{host}", put(set_app_rule).delete(remove_app))
}

async fn groups(State(app): State<AppState>, _: Admin) -> impl IntoResponse {
    Json(app.groups())
}

async fn apps(State(app): State<AppState>, _: Admin) -> impl IntoResponse {
    Json(app.apps())
}

#[derive(Deserialize)]
struct NewApp {
    host: String,
}

async fn add_app(
    State(app): State<AppState>,
    _: Admin,
    Json(body): Json<NewApp>,
) -> ApiResult<impl IntoResponse> {
    Ok((StatusCode::CREATED, Json(app.add_app(&body.host).await?)))
}

#[derive(Deserialize)]
struct AppRuleBody {
    #[serde(default)]
    groups: Vec<String>,
    #[serde(default)]
    confirm_lockout: bool,
}

async fn set_app_rule(
    State(app): State<AppState>,
    _: Admin,
    caller: Caller,
    Path(host): Path<String>,
    Json(body): Json<AppRuleBody>,
) -> ApiResult<impl IntoResponse> {
    Ok(Json(app.set_app_rule(&caller, body.confirm_lockout, &host, &body.groups).await?))
}

#[derive(Deserialize)]
struct AppRulesBody {
    hosts: Vec<String>,
    #[serde(default)]
    groups: Vec<String>,
    #[serde(default)]
    confirm_lockout: bool,
}

async fn set_app_rules(
    State(app): State<AppState>,
    _: Admin,
    caller: Caller,
    Json(body): Json<AppRulesBody>,
) -> ApiResult<impl IntoResponse> {
    Ok(Json(app.set_app_rules(&caller, body.confirm_lockout, &body.hosts, &body.groups).await?))
}

async fn remove_app(
    State(app): State<AppState>,
    _: Admin,
    Path(host): Path<String>,
) -> ApiResult<StatusCode> {
    app.remove_app(&host).await?;
    Ok(StatusCode::NO_CONTENT)
}
