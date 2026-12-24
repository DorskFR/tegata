use kagi::{Passkey, Removal};
use time::OffsetDateTime;
use uuid::Uuid;

use super::{PasskeyRecord, SessionRecord};
use crate::clock::SharedClock;
use crate::db::Db;
use crate::error::{ApiError, ApiResult};
use crate::model::State;

/// A session ends with the passkey that opened it, also when an older replica stored it late.
fn is_live(s: &State, token_hash: &str, at: OffsetDateTime) -> bool {
    let stored = |id| s.passkeys.iter().any(|p| p.id == id);
    s.sessions
        .iter()
        .any(|x| x.token_hash == token_hash && x.expires_at > at && x.passkey_id.is_none_or(stored))
}

/// Refused once `session` has ended, also when that happens while the browser answers.
pub async fn add_passkey(
    db: &Db,
    clock: &SharedClock,
    record: &PasskeyRecord,
    session: &SessionRecord,
) -> ApiResult<()> {
    db.update(|s| {
        if !is_live(s, &session.token_hash, clock.now()) {
            return Err(ApiError::Unauthorized);
        }
        if s.passkeys.iter().any(|p| p.passkey.cred_id() == record.passkey.cred_id()) {
            return Err(ApiError::Conflict("this passkey is already registered".into()));
        }
        s.passkeys.push(record.clone());
        Ok(())
    })
    .await
}

/// Stores the first passkey with the session it opens.
pub async fn add_first_passkey(
    db: &Db,
    clock: &SharedClock,
    record: &PasskeyRecord,
    session: &SessionRecord,
) -> ApiResult<()> {
    db.update(|s| {
        if !s.passkeys.is_empty() {
            return Err(ApiError::Conflict("setup was already completed".into()));
        }
        s.passkeys.push(record.clone());
        s.prune(clock.now());
        s.sessions.push(session.clone());
        Ok(())
    })
    .await
}

/// Ends the sessions the passkey opened, too. Refused once `session` has ended.
pub async fn remove_passkey(
    db: &Db,
    clock: &SharedClock,
    id: Uuid,
    keep_last: bool,
    session: &SessionRecord,
) -> ApiResult<Removal> {
    db.update(|s| {
        if !is_live(s, &session.token_hash, clock.now()) {
            return Err(ApiError::Unauthorized);
        }
        if !s.passkeys.iter().any(|p| p.id == id) {
            return Ok(Removal::NotFound);
        }
        if keep_last && s.passkeys.len() == 1 {
            return Ok(Removal::Last);
        }
        s.passkeys.retain(|p| p.id != id);
        s.sessions.retain(|x| x.passkey_id != Some(id));
        Ok(Removal::Removed { remaining: s.passkeys.len() })
    })
    .await
}

pub enum SignIn {
    /// With the passkey's name.
    Opened(String),
    /// The signature counter did not move past the stored one, so the key may have been cloned.
    Cloned(String),
}

/// Opens the session in the write that finds its passkey, so none outlives a passkey deleted
/// meanwhile, and that compares the counter, so no two sign-ins pass with the same one. `used`
/// is the passkey as the sign-in changed it, `None` if it did not even move its counter.
pub async fn sign_in(
    db: &Db,
    clock: &SharedClock,
    id: Uuid,
    used: Option<&Passkey>,
    session: &SessionRecord,
) -> ApiResult<SignIn> {
    let count = used.map_or(0, counter);
    db.update(|s| {
        let record = s
            .passkeys
            .iter_mut()
            .find(|p| p.id == id)
            .ok_or_else(|| ApiError::Forbidden("passkey is not registered".into()))?;
        let name = record.name.clone();
        let stored = counter(&record.passkey);
        if stored > 0 && count <= stored {
            return Ok(SignIn::Cloned(name));
        }
        if let Some(used) = used {
            record.passkey = used.clone();
        }
        record.last_used_at = Some(clock.now());
        s.prune(clock.now());
        s.sessions.push(session.clone());
        Ok(SignIn::Opened(name))
    })
    .await
}

pub fn session(db: &Db, token_hash: &str) -> Option<SessionRecord> {
    db.read().sessions.iter().find(|s| s.token_hash == token_hash).cloned()
}

pub fn session_passkey(db: &Db, token_hash: &str) -> Option<String> {
    let state = db.read();
    let id = state.sessions.iter().find(|s| s.token_hash == token_hash)?.passkey_id?;
    state.passkeys.iter().find(|p| p.id == id).map(|p| p.name.clone())
}

/// Checks the cached state, then the store, since another replica may have opened it.
pub async fn session_is_live(db: &Db, clock: &SharedClock, token_hash: &str) -> bool {
    let found = |s: &State| is_live(s, token_hash, clock.now());
    if found(db.read().as_ref()) {
        return true;
    }
    if let Err(err) = db.refresh_on_miss().await {
        tracing::warn!(error = ?err, "refreshing state failed");
    }
    found(db.read().as_ref())
}

pub async fn add_session(db: &Db, clock: &SharedClock, record: &SessionRecord) -> ApiResult<()> {
    db.update(|s| {
        s.prune(clock.now());
        s.sessions.push(record.clone());
        Ok(())
    })
    .await
}

pub async fn end_session(db: &Db, clock: &SharedClock, token_hash: &str) -> ApiResult<()> {
    db.update(|s| {
        s.prune(clock.now());
        s.sessions.retain(|x| x.token_hash != token_hash);
        Ok(())
    })
    .await
}

/// The signature counter, which webauthn-rs only exposes through its serde form.
pub fn counter(passkey: &Passkey) -> u64 {
    serde_json::to_value(passkey)
        .ok()
        .and_then(|v| v["cred"]["counter"].as_u64())
        .unwrap_or_default()
}
