use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use time::OffsetDateTime;

use crate::access::xfcc_hash;
use crate::devices::CertState;
use crate::model::State;

/// Fingerprint of the client certificate behind an admin request, from the gateway's
/// `x-forwarded-client-cert`. `None` when tegata is reached without a gateway.
pub struct Caller(pub Option<String>);

impl<S: Send + Sync> FromRequestParts<S> for Caller {
    type Rejection = std::convert::Infallible;

    fn from_request_parts(
        parts: &mut Parts,
        _: &S,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        std::future::ready(Ok(Self(
            parts
                .headers
                .get("x-forwarded-client-cert")
                .and_then(|v| v.to_str().ok())
                .and_then(xfcc_hash)
                .map(|h| h.to_ascii_lowercase()),
        )))
    }
}

/// What the caller's certificate is to tegata.
pub enum CallerDevice<'a> {
    Unidentified,
    Foreign,
    Device { name: &'a str, groups: &'a [String] },
}

pub fn caller_device<'a>(state: &'a State, caller: &Caller, t: OffsetDateTime) -> CallerDevice<'a> {
    let Some(fingerprint) = &caller.0 else { return CallerDevice::Unidentified };
    state
        .devices
        .iter()
        .find(|d| {
            d.certs
                .iter()
                .any(|c| &c.fingerprint_sha256 == fingerprint && c.state(t) == CertState::Active)
        })
        .map_or(CallerDevice::Foreign, |d| CallerDevice::Device {
            name: &d.name,
            groups: &d.groups,
        })
}
