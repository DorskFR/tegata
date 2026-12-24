use kagi::Passkey;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use url::Url;
use uuid::Uuid;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SessionRecord {
    pub token_hash: String,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    /// The passkey that signed in; deleting it ends the session.
    #[serde(default)]
    pub passkey_id: Option<Uuid>,
    #[serde(with = "time::serde::rfc3339::option", default)]
    pub authenticated_at: Option<OffsetDateTime>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PasskeyRecord {
    pub id: Uuid,
    pub name: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option", default)]
    pub last_used_at: Option<OffsetDateTime>,
    /// The passkey whose session added this one.
    #[serde(default)]
    pub added_by: Option<Uuid>,
    pub passkey: Passkey,
}

/// What the UI may know before anybody has signed in.
#[derive(Debug, Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[cfg_attr(test, ts(rename = "Session"))]
pub struct SessionView {
    pub authenticated: bool,
    /// The name of the passkey that opened this session, `None` before sign-in.
    pub passkey: Option<String>,
    pub setup_required: bool,
    pub rp_name: String,
    #[cfg_attr(test, ts(type = "string | null"))]
    pub feedback_url: Option<Url>,
}

#[derive(Debug, Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[cfg_attr(test, ts(rename = "Passkey"))]
pub struct PasskeyView {
    #[cfg_attr(test, ts(type = "string"))]
    pub id: Uuid,
    pub name: String,
    #[serde(with = "time::serde::rfc3339")]
    #[cfg_attr(test, ts(type = "string"))]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    #[cfg_attr(test, ts(type = "string | null"))]
    pub last_used_at: Option<OffsetDateTime>,
}

impl From<&PasskeyRecord> for PasskeyView {
    fn from(p: &PasskeyRecord) -> Self {
        Self {
            id: p.id,
            name: p.name.clone(),
            created_at: p.created_at,
            last_used_at: p.last_used_at,
        }
    }
}
