pub mod access;
pub mod account;
pub mod api;
pub mod app;
pub mod apps;
pub mod backup;
#[cfg(test)]
mod bindings;
pub mod clock;
pub mod config;
pub mod db;
pub mod devices;
pub mod enroll;
pub mod error;
pub mod model;
pub mod openbao;
pub mod store;
pub mod trust;
pub mod util;
pub mod web;

use std::time::Duration;

use axum::Router;
use axum::extract::{DefaultBodyLimit, MatchedPath, Request, State};
use axum::http::{HeaderValue, Method, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use tower_http::trace::TraceLayer;

pub use crate::app::{App, AppState};
use crate::error::ApiError;

const MAX_BODY: usize = 64 * 1024;

pub fn router(app: AppState) -> Router {
    let csp = HeaderValue::from_str(&web::content_security_policy(
        app.settings.feedback_origin().as_deref(),
    ))
    .unwrap_or_else(|_| HeaderValue::from_static("default-src 'self'"));
    let api = Router::new()
        .merge(account::router::api())
        .route("/config", get(api::config))
        .merge(devices::router::api())
        .merge(apps::router::api())
        .merge(enroll::router::api(&app))
        .route_layer(middleware::from_fn_with_state(app.clone(), same_origin));
    Router::new()
        .nest("/api", api)
        .merge(enroll::router::downloads(&app))
        .route("/ca.crt", get(api::ca_pem))
        .route("/crl.pem", get(api::crl_pem))
        .route("/healthz", get(ready))
        .route("/version", get(version))
        .fallback(web::serve)
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .layer(middleware::from_fn(move |req, next| security_headers(csp.clone(), req, next)))
        .layer(TraceLayer::new_for_http().make_span_with(request_span))
        .with_state(app)
}

/// Names the route, never the address: in an install link that is a secret.
fn request_span(req: &Request) -> tracing::Span {
    let route = req.extensions().get::<MatchedPath>().map_or("the UI", MatchedPath::as_str);
    tracing::debug_span!("request", method = %req.method(), route)
}

/// The Envoy ext_authz endpoint, served on its own port so it is never exposed publicly.
pub fn authz_router(app: AppState) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .fallback(any(access::router::check))
        .with_state(app)
}

/// Readiness: not ready while the state is too old to check certificates with.
async fn ready(State(app): State<AppState>) -> Response {
    if app.can_admit() {
        "ok".into_response()
    } else {
        (axum::http::StatusCode::SERVICE_UNAVAILABLE, "state is stale").into_response()
    }
}

async fn version() -> axum::Json<serde_json::Value> {
    axum::Json(serde_json::json!({ "version": env!("CARGO_PKG_VERSION") }))
}

/// Rejects state-changing API calls that do not come from the app's own origin.
async fn same_origin(State(app): State<AppState>, req: Request, next: Next) -> Response {
    if matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS) {
        return next.run(req).await;
    }
    let origin = req.headers().get(header::ORIGIN).and_then(|v| v.to_str().ok());
    if origin != Some(app.settings.origin().as_str()) {
        return ApiError::Forbidden("cross-origin request refused".into()).into_response();
    }
    next.run(req).await
}

async fn security_headers(csp: HeaderValue, req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(header::CONTENT_SECURITY_POLICY, csp);
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    resp
}

/// Sweeps stale enrollments every minute, refreshes the published CRL periodically, and
/// picks up other replicas' writes and service identity changes every few seconds.
pub fn spawn_background(app: AppState, crl_every: Duration) {
    let refresher = app.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(2));
        loop {
            tick.tick().await;
            if let Err(err) = refresher.db.refresh().await {
                tracing::warn!(error = ?err, "refreshing state failed");
            }
        }
    });
    let copier = app.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(2));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            if let Err(err) = copier.save_copy().await {
                tracing::warn!(error = ?err, "saving the copy of the state failed");
            }
        }
    });
    let follower = app.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(10));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            if let Err(err) = follower.follow_copy().await {
                tracing::error!(error = ?err, "the state store is away and the saved copy is no help");
            }
        }
    });
    let identities = app.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(5));
        loop {
            tick.tick().await;
            if let Err(err) = identities.identities.reload() {
                tracing::error!(error = ?err, "reloading service identities failed, keeping the previous list");
            }
        }
    });
    let sweeper = app.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        loop {
            tick.tick().await;
            if let Err(err) = sweeper.sweep().await {
                tracing::error!(error = ?err, "sweep failed");
            }
        }
    });
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(crl_every);
        loop {
            tick.tick().await;
            if let Err(err) = app.refresh_crl().await {
                tracing::error!(error = ?err, "refreshing the CRL failed");
            }
        }
    });
}
