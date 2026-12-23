use std::time::Duration;

use time::OffsetDateTime;
use uuid::Uuid;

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

/// Waits before a write whose answer never came is sent again.
const RESEND_AFTER: [Duration; 2] = [Duration::from_millis(200), Duration::from_secs(1)];

/// A silent store must not block a download forever: three 20 s store calls would stack up.
const DOWNLOAD_DEADLINE: Duration = Duration::from_secs(25);

pub struct Taken {
    pub link: EnrollmentRecord,
    pub bundle: Bundle,
    /// Serials of the certs it replaces.
    pub superseded: Vec<String>,
}

enum Stop {
    /// An earlier write of this download got through, only its answer did not.
    AlreadyMine,
    Failed(ApiError),
}

impl From<ApiError> for Stop {
    fn from(err: ApiError) -> Self {
        Self::Failed(err)
    }
}

impl From<anyhow::Error> for Stop {
    fn from(err: anyhow::Error) -> Self {
        Self::Failed(err.into())
    }
}

/// Takes the link out with what it hands out, marks its cert installed by `download` and retires
/// the ones it replaces.
fn use_up(
    s: &mut State,
    link_token: &LinkToken<'_>,
    download: Uuid,
    t: OffsetDateTime,
) -> ApiResult<Taken> {
    s.prune(t);
    let at = s.enrollments.iter().position(|e| link_token.opens(e)).ok_or(ApiError::NotFound)?;
    let link = s.enrollments.remove(at);
    let bundle = link_token.open(&link)?;
    let d = s.devices.iter_mut().find(|d| d.id == link.device_id).ok_or(ApiError::NotFound)?;
    let cert = d.cert_mut(&link.serial).ok_or(ApiError::NotFound)?;
    if cert.state(t) != CertState::Pending {
        return Err(ApiError::NotFound);
    }
    cert.enrolled_at = Some(t);
    cert.installed_by = Some(download);
    let mut superseded = Vec::new();
    for old in d.certs.iter_mut().filter(|c| c.serial != link.serial) {
        if old.state(t) == CertState::Active {
            old.revoked_at = Some(t);
            old.superseded = true;
            superseded.push(old.serial.clone());
        }
    }
    Ok(Taken { link, bundle, superseded })
}

fn installed_by(s: &State, download: Uuid, t: OffsetDateTime) -> bool {
    let mut certs = s.devices.iter().flat_map(|d| &d.certs);
    certs.any(|c| c.installed_by == Some(download) && c.state(t) == CertState::Active)
}

/// Uses the link up in one check-and-set write, so only one download can ever get it. When the
/// answer to that write is lost, the same write is sent again: either it goes through now, or the
/// state shows whose download was first. Reading alone would miss a write that lands later.
pub async fn take(db: &Db, clock: &SharedClock, token: &str) -> ApiResult<Taken> {
    tokio::time::timeout(DOWNLOAD_DEADLINE, take_inner(db, clock, token)).await.unwrap_or_else(
        |_| {
            Err(ApiError::Internal(anyhow::anyhow!(
                "the download did not finish in {DOWNLOAD_DEADLINE:?}"
            )))
        },
    )
}

async fn take_inner(db: &Db, clock: &SharedClock, token: &str) -> ApiResult<Taken> {
    let link_token = LinkToken::new(token);
    let download = Uuid::new_v4();
    let mut sent = None;
    let mut resend_after = RESEND_AFTER.into_iter();
    let mut looked_again = false;
    let mut confirming = false;
    loop {
        if confirming {
            // Whether an earlier write of ours landed may only be read from a store load that
            // started after the pause: a revoke on another replica can have passed the cached
            // snapshot already. A load that fails is itself another lost answer.
            if let Err(err) = db.refresh().await {
                let Some(pause) = resend_after.next() else { return Err(err.into()) };
                tracing::warn!(error = ?err, "reloading before a resend failed");
                tokio::time::sleep(pause).await;
                continue;
            }
        }
        let written = db
            .update(|s| {
                let t = clock.now();
                if sent.is_some() && installed_by(s, download, t) {
                    return Err(Stop::AlreadyMine);
                }
                sent = Some(use_up(s, &link_token, download, t)?);
                Ok(())
            })
            .await;
        let err = match written {
            Ok(()) | Err(Stop::AlreadyMine) => return sent.ok_or(ApiError::NotFound),
            Err(Stop::Failed(err)) => err,
        };
        match err {
            ApiError::NotFound if confirming => return Err(ApiError::NotFound),
            ApiError::NotFound if !looked_again => {
                looked_again = true;
                if let Err(err) = db.refresh_on_miss().await {
                    tracing::warn!(error = ?err, "refreshing state failed");
                }
            }
            ApiError::NotFound => return Err(ApiError::NotFound),
            ApiError::Internal(err) if sent.is_some() => {
                let Some(pause) = resend_after.next() else { return Err(err.into()) };
                tracing::warn!(error = ?err, "no answer to the write of a download, sending it again");
                tokio::time::sleep(pause).await;
                confirming = true;
            }
            err => return Err(err),
        }
    }
}
