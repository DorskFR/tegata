use axum::Json;
use axum::extract::State;
use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use time::OffsetDateTime;

use crate::account::Admin;
use crate::app::AppState;
use crate::apps::{Caller, CallerDevice, caller_device};
use crate::error::ApiResult;

/// The certificate behind a request, by the name tegata knows it under.
#[derive(Debug, Serialize)]
#[serde(untagged)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub enum ThisDevice {
    Device { name: String, groups: Vec<String> },
    Foreign { name: () },
}

#[derive(Debug, Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct ValidityDays {
    pub default: u32,
    pub max: u32,
    pub presets: Vec<u32>,
}

#[derive(Debug, Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[cfg_attr(test, ts(rename = "Config"))]
pub struct ConfigView {
    pub own_host: Option<String>,
    /// `None` without a gateway in front.
    pub this_device: Option<ThisDevice>,
    pub validity_days: ValidityDays,
    pub expiring_days: u32,
    pub stale_days: u32,
    pub enrollment_minutes: u32,
    pub ca_subject: String,
    #[serde(with = "time::serde::rfc3339")]
    #[cfg_attr(test, ts(type = "string"))]
    pub ca_not_after: OffsetDateTime,
}

pub async fn config(State(app): State<AppState>, _: Admin, caller: Caller) -> Json<ConfigView> {
    let s = &app.settings;
    let state = app.db.read();
    let this_device = match caller_device(&state, &caller, app.clock.now()) {
        CallerDevice::Unidentified => None,
        CallerDevice::Foreign => Some(ThisDevice::Foreign { name: () }),
        CallerDevice::Device { name, groups } => {
            Some(ThisDevice::Device { name: name.to_owned(), groups: groups.to_vec() })
        }
    };
    Json(ConfigView {
        own_host: app.own_host(),
        this_device,
        validity_days: ValidityDays {
            default: s.default_validity_days,
            max: s.max_validity_days,
            presets: s.validity_presets.clone(),
        },
        expiring_days: s.expiring_days,
        stale_days: s.stale_days,
        enrollment_minutes: s.enrollment_minutes,
        ca_subject: app.ca.subject().to_owned(),
        ca_not_after: app.ca.not_after(),
    })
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
