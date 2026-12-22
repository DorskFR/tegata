use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use time::OffsetDateTime;

use super::EnrollmentRecord;
use crate::clock::SharedClock;
use crate::db::Db;
use crate::devices::CertState;
use crate::error::{ApiError, ApiResult};
use crate::model::State;
use crate::util::sha256_hex;

pub fn token_hash(token: &str) -> String {
    sha256_hex(token.as_bytes())
}

pub fn p12_bytes(record: &EnrollmentRecord) -> anyhow::Result<Vec<u8>> {
    Ok(STANDARD.decode(&record.p12_base64)?)
}

pub fn encode_p12(p12: &[u8]) -> String {
    STANDARD.encode(p12)
}

/// Device name and expiry of a still usable link; checks the store again on a miss
/// in case another replica created it.
pub async fn find(db: &Db, clock: &SharedClock, token: &str) -> Option<(String, OffsetDateTime)> {
    let hash = token_hash(token);
    let find = |state: &State| {
        let t = clock.now();
        state
            .enrollments
            .iter()
            .find(|e| e.token_hash == hash && e.expires_at > t)
            .map(|e| (e.device_name.clone(), e.expires_at))
    };
    if let Some(found) = find(db.read().as_ref()) {
        return Some(found);
    }
    if let Err(err) = db.refresh_on_miss().await {
        tracing::warn!(error = ?err, "refreshing state failed");
    }
    find(db.read().as_ref())
}

/// Takes the link out, marks its cert installed and retires the ones it replaces, whose serials
/// come back too. One check-and-set write, so only one replica can serve a link.
pub async fn take(
    db: &Db,
    clock: &SharedClock,
    token: &str,
) -> ApiResult<(EnrollmentRecord, Vec<String>)> {
    let hash = token_hash(token);
    let mut superseded = Vec::new();
    let mut take = |s: &mut State| {
        superseded.clear();
        let t = clock.now();
        s.prune(t);
        let at =
            s.enrollments.iter().position(|e| e.token_hash == hash).ok_or(ApiError::NotFound)?;
        let link = s.enrollments.remove(at);
        let d = s.devices.iter_mut().find(|d| d.id == link.device_id).ok_or(ApiError::NotFound)?;
        let cert = d.cert_mut(&link.serial).ok_or(ApiError::NotFound)?;
        if cert.state(t) != CertState::Pending {
            return Err(ApiError::NotFound);
        }
        cert.enrolled_at = Some(t);
        for old in d.certs.iter_mut().filter(|c| c.serial != link.serial) {
            if old.state(t) == CertState::Active {
                old.revoked_at = Some(t);
                old.superseded = true;
                superseded.push(old.serial.clone());
            }
        }
        Ok::<_, ApiError>(link)
    };
    let link = match db.update(&mut take).await {
        Err(ApiError::NotFound) => {
            if let Err(err) = db.refresh_on_miss().await {
                tracing::warn!(error = ?err, "refreshing state failed");
            }
            db.update(&mut take).await
        }
        other => other,
    }?;
    Ok((link, superseded))
}
