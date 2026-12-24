use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use axum_extra::extract::CookieJar;
use kagi::{PublicKeyCredential, RegisterPublicKeyCredential};
use serde::Deserialize;
use uuid::Uuid;

use super::caller::is_signed_in;
use super::{Admin, ClientAddress, PasskeyView, SessionView, cookies};
use crate::app::AppState;
use crate::error::{ApiError, ApiResult};

pub fn api() -> Router<AppState> {
    Router::new()
        .route("/session", get(session))
        .route("/auth/register/start", post(register_start))
        .route("/auth/register/finish", post(register_finish))
        .route("/auth/login/start", post(login_start))
        .route("/auth/login/finish", post(login_finish))
        .route("/auth/logout", post(logout))
        .route("/passkeys", get(passkeys))
        .route("/passkeys/{id}", delete(delete_passkey))
}

async fn session(State(app): State<AppState>, jar: CookieJar) -> ApiResult<Json<SessionView>> {
    let setup_required = app.setup_required();
    let authenticated = is_signed_in(&app, &jar).await?;
    let token = cookies::session(&jar).filter(|_| authenticated);
    Ok(Json(SessionView {
        authenticated,
        passkey: token.and_then(|t| app.session_passkey(t)),
        setup_required,
        rp_name: app.settings.rp_name.clone(),
        feedback_url: app.settings.feedback_url.clone(),
    }))
}

#[derive(Deserialize)]
struct RegisterStart {
    name: String,
    setup_token: Option<String>,
}

async fn register_start(
    State(app): State<AppState>,
    ClientAddress(address): ClientAddress,
    jar: CookieJar,
    Json(body): Json<RegisterStart>,
) -> ApiResult<impl IntoResponse> {
    let session = cookies::session(&jar);
    let (ceremony, options) =
        app.start_registration(session, address, &body.name, body.setup_token.as_deref()).await?;
    Ok((jar.add(cookies::new_challenge(&app.settings, ceremony)), Json(options)))
}

#[derive(Deserialize)]
struct RegisterFinish {
    credential: RegisterPublicKeyCredential,
}

async fn register_finish(
    State(app): State<AppState>,
    ClientAddress(address): ClientAddress,
    jar: CookieJar,
    Json(body): Json<RegisterFinish>,
) -> ApiResult<impl IntoResponse> {
    let (session, ceremony) = (cookies::session(&jar), cookies::challenge(&jar));
    let token = app.finish_registration(session, ceremony, address, &body.credential).await?;
    let mut jar = jar.remove(cookies::no_challenge());
    if let Some(token) = token {
        jar = jar.add(cookies::new_session(&app.settings, token));
    }
    Ok((jar, StatusCode::NO_CONTENT))
}

async fn login_start(
    State(app): State<AppState>,
    ClientAddress(address): ClientAddress,
    jar: CookieJar,
) -> ApiResult<impl IntoResponse> {
    let (ceremony, options) = app.start_login(address).await?;
    Ok((jar.add(cookies::new_challenge(&app.settings, ceremony)), Json(options)))
}

async fn login_finish(
    State(app): State<AppState>,
    ClientAddress(address): ClientAddress,
    jar: CookieJar,
    Json(credential): Json<PublicKeyCredential>,
) -> ApiResult<impl IntoResponse> {
    let token = app.finish_login(cookies::challenge(&jar), address, &credential).await?;
    let jar = jar.remove(cookies::no_challenge()).add(cookies::new_session(&app.settings, token));
    Ok((jar, StatusCode::NO_CONTENT))
}

/// Keeps the cookie when the session could not be ended, so signing out can be tried again.
async fn logout(State(app): State<AppState>, jar: CookieJar) -> ApiResult<impl IntoResponse> {
    if let Some(token) = cookies::session(&jar) {
        app.end_session(token).await.map_err(|err| {
            tracing::error!(error = ?err, "ending a session failed");
            ApiError::Unavailable(
                "signing out failed, you may still be signed in: try again".into(),
            )
        })?;
    }
    Ok((jar.remove(cookies::no_session()), StatusCode::NO_CONTENT))
}

async fn passkeys(State(app): State<AppState>, _: Admin) -> Json<Vec<PasskeyView>> {
    Json(app.passkey_views())
}

async fn delete_passkey(
    State(app): State<AppState>,
    jar: CookieJar,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    app.delete_passkey(cookies::session(&jar), id).await?;
    Ok(StatusCode::NO_CONTENT)
}
