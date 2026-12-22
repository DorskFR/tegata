use axum::Json;
use axum::extract::State;
use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

use crate::account::Admin;
use crate::app::AppState;
use crate::apps::{Caller, CallerDevice, caller_device};
use crate::error::ApiResult;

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
