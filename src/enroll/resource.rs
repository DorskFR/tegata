use time::OffsetDateTime;

use super::EnrollmentRecord;
use super::link::{Bundle, LinkToken};
use crate::clock::SharedClock;
use crate::db::Db;
use crate::devices::CertState;
use crate::error::{ApiError, ApiResult};
use crate::model::State;

/// Device name and expiry of a still usable link; checks the store again on a miss
/// in case another replica created it.
pub async fn find(db: &Db, clock: &SharedClock, token: &str) -> Option<(String, OffsetDateTime)> {
    let link = LinkToken::new(token);
    let find = |state: &State| {
        let t = clock.now();
        state
            .enrollments
            .iter()
            .find(|e| link.opens(e) && e.expires_at > t)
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

/// Takes the link out with what it hands out, marks its cert installed and retires the ones it
/// replaces, whose serials come back too. One check-and-set write, so only one replica can serve a link.
pub async fn take(
    db: &Db,
    clock: &SharedClock,
    token: &str,
) -> ApiResult<(EnrollmentRecord, Bundle, Vec<String>)> {
    let link_token = LinkToken::new(token);
    let mut superseded = Vec::new();
    let mut take = |s: &mut State| {
        superseded.clear();
        let t = clock.now();
        s.prune(t);
        let at =
            s.enrollments.iter().position(|e| link_token.opens(e)).ok_or(ApiError::NotFound)?;
        let link = s.enrollments.remove(at);
        let bundle = link_token.open(&link)?;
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
        Ok::<_, ApiError>((link, bundle))
    };
    let (link, bundle) = match db.update(&mut take).await {
        Err(ApiError::NotFound) => {
            if let Err(err) = db.refresh_on_miss().await {
                tracing::warn!(error = ?err, "refreshing state failed");
            }
            db.update(&mut take).await
        }
        other => other,
    }?;
    Ok((link, bundle, superseded))
}
