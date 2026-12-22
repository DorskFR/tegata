use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

/// A one-shot install link. The bundles are encrypted with a password that is not stored.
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
pub struct Enrollment {
    /// The certificate this link installs.
    pub serial: String,
    pub url: String,
    pub password: String,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

pub enum Download {
    Profile,
    Pkcs12,
}
