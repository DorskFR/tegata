use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

/// A one-shot install link. The bundles are encrypted with a password that is not stored, and
/// again with a key from the link (see `LinkToken`). An older replica drops fields it does not
/// know at its next write, so what they hold may change, but not which there are.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EnrollmentRecord {
    pub token_hash: String,
    pub device_id: Uuid,
    pub device_name: String,
    pub serial: String,
    pub p12_base64: String,
    pub mobileconfig: String,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

#[derive(Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct Enrollment {
    /// The certificate this link installs.
    pub serial: String,
    pub url: String,
    pub password: String,
    #[serde(with = "time::serde::rfc3339")]
    #[cfg_attr(test, ts(type = "string"))]
    pub expires_at: OffsetDateTime,
}

pub enum Download {
    Profile,
    Pkcs12,
}

/// What an install link says about itself.
#[derive(Debug, Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct EnrollInfo {
    pub device_name: String,
    #[serde(with = "time::serde::rfc3339")]
    #[cfg_attr(test, ts(type = "string"))]
    pub expires_at: OffsetDateTime,
}
