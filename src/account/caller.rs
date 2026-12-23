use std::future::{Future, ready};
use std::net::{IpAddr, SocketAddr};

use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::request::Parts;
use axum_extra::extract::CookieJar;

use super::cookies;
use crate::app::{App, AppState};
use crate::error::{ApiError, ApiResult};

/// The client address the gateway saw, if tegata sits behind one.
pub struct ClientAddress(pub Option<IpAddr>);

impl FromRequestParts<AppState> for ClientAddress {
    type Rejection = std::convert::Infallible;

    fn from_request_parts(
        parts: &mut Parts,
        app: &AppState,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        let forwarded = crate::access::forwarded_ip(&parts.headers, app.settings.trusted_hops)
            .and_then(|ip| ip.parse().ok());
        let peer = || parts.extensions.get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip());
        ready(Ok(Self(forwarded.or_else(peer))))
    }
}

pub async fn is_signed_in(app: &App, jar: &CookieJar) -> ApiResult<bool> {
    match cookies::session(jar) {
        Some(token) => app.session_valid(token).await,
        None => Ok(false),
    }
}

/// Extractor guarding the admin API.
pub struct Admin;

impl FromRequestParts<AppState> for Admin {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        app: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let jar = CookieJar::from_headers(&parts.headers);
        if is_signed_in(app, &jar).await? { Ok(Self) } else { Err(ApiError::Unauthorized) }
    }
}
