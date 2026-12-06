use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum_extra::extract::CookieJar;
use kagi::{PublicKeyCredential, RegisterPublicKeyCredential};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::app::{AppState, Download};
use crate::auth::{Admin, ClientAddress, SESSION_COOKIE, is_signed_in};
use crate::error::{ApiError, ApiResult};
use crate::rules::{Caller, CallerDevice, caller_device};

pub async fn session(State(app): State<AppState>, jar: CookieJar) -> Json<Value> {
    let setup_required = app.db.read().passkeys.is_empty();
    Json(json!({
        "authenticated": is_signed_in(&app, &jar).await,
        "setup_required": setup_required,
        "rp_name": app.settings.rp_name,
        "feedback_url": app.settings.feedback_url,
    }))
}

pub async fn config(State(app): State<AppState>, _: Admin, caller: Caller) -> Json<Value> {
    let s = &app.settings;
    let state = app.db.read();
    let this_device = match caller_device(&state, &caller, app.clock.now()) {
        CallerDevice::Unidentified => Value::Null,
        CallerDevice::Foreign => json!({ "name": null }),
        CallerDevice::Device { name, groups } => json!({ "name": name, "groups": groups }),
    };
    Json(json!({
        "own_host": app.own_host(),
        "this_device": this_device,
        "validity_days": {
            "default": s.default_validity_days,
            "max": s.max_validity_days,
            "presets": s.validity_presets,
        },
        "expiring_days": s.expiring_days,
        "stale_days": s.stale_days,
        "enrollment_minutes": s.enrollment_minutes,
        "ca_subject": app.ca.subject(),
        "ca_not_after": app.ca.not_after().format(&time::format_description::well_known::Rfc3339).ok(),
    }))
}

#[derive(Deserialize)]
pub struct RegisterStart {
    name: String,
    setup_token: Option<String>,
}

pub async fn register_start(
    State(app): State<AppState>,
    ClientAddress(address): ClientAddress,
    jar: CookieJar,
    Json(body): Json<RegisterStart>,
) -> ApiResult<impl IntoResponse> {
    let (jar, challenge) =
        app.start_registration(jar, address, &body.name, body.setup_token.as_deref()).await?;
    Ok((jar, Json(challenge)))
}

#[derive(Deserialize)]
pub struct RegisterFinish {
    credential: RegisterPublicKeyCredential,
}

pub async fn register_finish(
    State(app): State<AppState>,
    ClientAddress(address): ClientAddress,
    jar: CookieJar,
    Json(body): Json<RegisterFinish>,
) -> ApiResult<impl IntoResponse> {
    let jar = app.finish_registration(jar, address, &body.credential).await?;
    Ok((jar, StatusCode::NO_CONTENT))
}

pub async fn login_start(
    State(app): State<AppState>,
    ClientAddress(address): ClientAddress,
    jar: CookieJar,
) -> ApiResult<impl IntoResponse> {
    let (jar, challenge) = app.start_login(jar, address).await?;
    Ok((jar, Json(challenge)))
}

pub async fn login_finish(
    State(app): State<AppState>,
    ClientAddress(address): ClientAddress,
    jar: CookieJar,
    Json(credential): Json<PublicKeyCredential>,
) -> ApiResult<impl IntoResponse> {
    Ok((app.finish_login(jar, address, &credential).await?, StatusCode::NO_CONTENT))
}

pub async fn logout(State(app): State<AppState>, jar: CookieJar) -> impl IntoResponse {
    if let Some(c) = jar.get(SESSION_COOKIE)
        && let Err(err) = app.end_session(c.value()).await
    {
        tracing::warn!(error = ?err, "ending a session failed");
    }
    (
        jar.remove(axum_extra::extract::cookie::Cookie::build(SESSION_COOKIE).path("/")),
        StatusCode::NO_CONTENT,
    )
}

pub async fn passkeys(State(app): State<AppState>, _: Admin) -> Json<Value> {
    let list: Vec<Value> = app
        .db
        .read()
        .passkeys
        .iter()
        .map(|p| {
            json!({
                "id": p.id,
                "name": p.name,
                "created_at": p.created_at.format(&time::format_description::well_known::Rfc3339).ok(),
                "last_used_at": p.last_used_at.and_then(|t| t.format(&time::format_description::well_known::Rfc3339).ok()),
            })
        })
        .collect();
    Json(Value::Array(list))
}

pub async fn delete_passkey(
    State(app): State<AppState>,
    jar: CookieJar,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    app.delete_passkey(&jar, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn devices(State(app): State<AppState>, _: Admin) -> impl IntoResponse {
    Json(app.devices())
}

#[derive(Deserialize)]
pub struct NewDevice {
    name: String,
    #[serde(default)]
    owner: String,
    #[serde(default)]
    groups: Vec<String>,
    validity_days: Option<u32>,
}

pub async fn create_device(
    State(app): State<AppState>,
    _: Admin,
    Json(body): Json<NewDevice>,
) -> ApiResult<impl IntoResponse> {
    let created =
        app.create_device(&body.name, &body.owner, &body.groups, body.validity_days).await?;
    Ok((StatusCode::CREATED, Json(created)))
}

#[derive(Deserialize, Default)]
pub struct Rotate {
    validity_days: Option<u32>,
}

pub async fn rotate(
    State(app): State<AppState>,
    _: Admin,
    Path(id): Path<Uuid>,
    body: Option<Json<Rotate>>,
) -> ApiResult<impl IntoResponse> {
    let body = body.map(|b| b.0).unwrap_or_default();
    Ok(Json(app.rotate(id, body.validity_days).await?))
}

pub async fn new_enrollment(
    State(app): State<AppState>,
    _: Admin,
    Path(id): Path<Uuid>,
) -> ApiResult<impl IntoResponse> {
    Ok(Json(app.new_enrollment(id).await?))
}

pub async fn revoke(
    State(app): State<AppState>,
    _: Admin,
    Path(id): Path<Uuid>,
) -> ApiResult<impl IntoResponse> {
    Ok(Json(app.revoke_device(id).await?))
}

pub async fn delete_device(
    State(app): State<AppState>,
    _: Admin,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    app.delete_device(id).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn enrollment(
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

pub async fn download_profile(
    State(app): State<AppState>,
    Path(token): Path<String>,
) -> ApiResult<Response> {
    let (bytes, name) = app.download(&token, &Download::Profile).await?;
    Ok(attachment(bytes, "application/x-apple-aspen-config", &name, "mobileconfig"))
}

pub async fn download_p12(
    State(app): State<AppState>,
    Path(token): Path<String>,
) -> ApiResult<Response> {
    let (bytes, name) = app.download(&token, &Download::Pkcs12).await?;
    Ok(attachment(bytes, "application/x-pkcs12", &name, "p12"))
}

pub async fn ca_pem(State(app): State<AppState>) -> Response {
    let mut resp = app.ca.ca_pem().to_owned().into_response();
    resp.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static("application/x-pem-file"));
    resp
}

pub async fn crl_pem(State(app): State<AppState>) -> ApiResult<Response> {
    let mut resp = app.ca.crl_pem().await?.into_response();
    resp.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static("application/x-pem-file"));
    Ok(resp)
}

#[derive(Deserialize)]
pub struct DevicePatch {
    groups: Vec<String>,
    #[serde(default)]
    confirm_lockout: bool,
}

pub async fn patch_device(
    State(app): State<AppState>,
    _: Admin,
    caller: Caller,
    Path(id): Path<Uuid>,
    Json(body): Json<DevicePatch>,
) -> ApiResult<impl IntoResponse> {
    Ok(Json(app.set_device_groups(&caller, body.confirm_lockout, id, &body.groups).await?))
}

pub async fn groups(State(app): State<AppState>, _: Admin) -> impl IntoResponse {
    Json(app.groups())
}

pub async fn apps(State(app): State<AppState>, _: Admin) -> impl IntoResponse {
    Json(app.apps())
}

#[derive(Deserialize)]
pub struct NewApp {
    host: String,
}

pub async fn add_app(
    State(app): State<AppState>,
    _: Admin,
    Json(body): Json<NewApp>,
) -> ApiResult<impl IntoResponse> {
    Ok((StatusCode::CREATED, Json(app.add_app(&body.host).await?)))
}

#[derive(Deserialize)]
pub struct AppRuleBody {
    restricted: bool,
    #[serde(default)]
    groups: Vec<String>,
    #[serde(default)]
    confirm_lockout: bool,
}

pub async fn set_app_rule(
    State(app): State<AppState>,
    _: Admin,
    caller: Caller,
    Path(host): Path<String>,
    Json(body): Json<AppRuleBody>,
) -> ApiResult<impl IntoResponse> {
    Ok(Json(
        app.set_app_rule(&caller, body.confirm_lockout, &host, body.restricted, &body.groups)
            .await?,
    ))
}

#[derive(Deserialize)]
pub struct AppRulesBody {
    hosts: Vec<String>,
    restricted: bool,
    #[serde(default)]
    groups: Vec<String>,
    #[serde(default)]
    confirm_lockout: bool,
}

pub async fn set_app_rules(
    State(app): State<AppState>,
    _: Admin,
    caller: Caller,
    Json(body): Json<AppRulesBody>,
) -> ApiResult<impl IntoResponse> {
    Ok(Json(
        app.set_app_rules(
            &caller,
            body.confirm_lockout,
            &body.hosts,
            body.restricted,
            &body.groups,
        )
        .await?,
    ))
}

pub async fn remove_app(
    State(app): State<AppState>,
    _: Admin,
    Path(host): Path<String>,
) -> ApiResult<StatusCode> {
    app.remove_app(&host).await?;
    Ok(StatusCode::NO_CONTENT)
}
