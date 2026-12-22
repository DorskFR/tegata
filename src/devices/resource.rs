use time::OffsetDateTime;
use uuid::Uuid;

use super::{CertRecord, CertState, Device, RetiredCert};
use crate::clock::SharedClock;
use crate::db::Db;
use crate::enroll::EnrollmentRecord;
use crate::error::{ApiError, ApiResult};
use crate::model::State;

pub fn find(db: &Db, id: Uuid) -> ApiResult<Device> {
    db.read().devices.iter().find(|d| d.id == id).cloned().ok_or(ApiError::NotFound)
}

fn find_mut(s: &mut State, id: Uuid) -> ApiResult<&mut Device> {
    s.devices.iter_mut().find(|d| d.id == id).ok_or(ApiError::NotFound)
}

pub fn check_name_is_free(s: &State, name: &str) -> ApiResult<()> {
    if s.devices.iter().any(|d| d.name.eq_ignore_ascii_case(name)) {
        return Err(ApiError::Conflict(format!("a device named {name} already exists")));
    }
    Ok(())
}

/// Adds a device with the link that installs its first cert; `device` gets the time of the write.
pub async fn add(
    db: &Db,
    clock: &SharedClock,
    device: Device,
    link: &EnrollmentRecord,
) -> ApiResult<Device> {
    db.update(|s| {
        s.prune(clock.now());
        check_name_is_free(s, &device.name)?;
        let device = Device { created_at: clock.now(), ..device.clone() };
        s.devices.push(device.clone());
        s.enrollments.push(link.clone());
        Ok(device)
    })
    .await
}

/// Puts `record` and its link in place of whatever waited to be installed, whose serials come
/// back too.
pub async fn replace_pending(
    db: &Db,
    clock: &SharedClock,
    id: Uuid,
    record: &CertRecord,
    link: &EnrollmentRecord,
) -> ApiResult<(Device, Vec<String>)> {
    db.update(|s| {
        s.prune(clock.now());
        s.enrollments.retain(|e| e.device_id != id);
        s.enrollments.push(link.clone());
        let d = find_mut(s, id)?;
        let t = clock.now();
        let mut stale = Vec::new();
        for cert in d.certs.iter_mut().filter(|c| c.state(t) == CertState::Pending) {
            cert.revoked_at = Some(t);
            stale.push(cert.serial.clone());
        }
        d.certs.push(record.clone());
        Ok((d.clone(), stale))
    })
    .await
}

/// Refuses every live cert of the device from now on, whose serials come back too.
pub async fn revoke(db: &Db, clock: &SharedClock, id: Uuid) -> ApiResult<(Device, Vec<String>)> {
    db.update(|s| {
        s.enrollments.retain(|e| e.device_id != id);
        let d = find_mut(s, id)?;
        let t = clock.now();
        let mut serials = Vec::new();
        for cert in d.certs.iter_mut().filter(|c| c.is_live(t)) {
            cert.revoked_at = Some(t);
            serials.push(cert.serial.clone());
        }
        Ok((d.clone(), serials))
    })
    .await
}

pub fn set_groups(s: &mut State, id: Uuid, groups: &[String]) -> ApiResult<Device> {
    let d = find_mut(s, id)?;
    d.groups = groups.to_vec();
    Ok(d.clone())
}

pub async fn remove(db: &Db, clock: &SharedClock, id: Uuid) -> ApiResult<()> {
    db.update(|s| {
        let d = s.devices.iter().find(|d| d.id == id).ok_or(ApiError::NotFound)?;
        let t = clock.now();
        if d.has_live_cert(t) {
            return Err(ApiError::Conflict("revoke the device before deleting it".into()));
        }
        if d.certs.iter().any(|c| c.awaits_ca_revoke(t)) {
            return Err(ApiError::Conflict(
                "the CA has not confirmed the revocation yet, so the certificate is not \
                     on the CRL; tegata retries every minute, delete the device after that"
                    .into(),
            ));
        }
        let retired: Vec<RetiredCert> = d
            .certs
            .iter()
            .filter(|c| c.not_after > t)
            .map(|c| RetiredCert {
                fingerprint_sha256: c.fingerprint_sha256.clone(),
                serial: c.serial.clone(),
                device_name: d.name.clone(),
                not_after: c.not_after,
            })
            .collect();
        s.retired.extend(retired);
        s.devices.retain(|d| d.id != id);
        Ok(())
    })
    .await
}

pub async fn record_ca_revocations(
    db: &Db,
    serials: &[String],
    at: OffsetDateTime,
) -> anyhow::Result<()> {
    db.update(|s| {
        for cert in s.devices.iter_mut().flat_map(|d| d.certs.iter_mut()) {
            if serials.contains(&cert.serial) {
                cert.ca_revoked_at.get_or_insert(at);
            }
        }
        Ok(())
    })
    .await
}

/// What the sweep found: serials whose link is gone, now refused, and serials the CA has not
/// confirmed as revoked.
pub struct Swept {
    pub orphans: Vec<String>,
    pub unconfirmed: Vec<String>,
}

pub async fn sweep(db: &Db, t: OffsetDateTime) -> anyhow::Result<Swept> {
    db.update(|s| {
        let mut swept = Swept { orphans: Vec::new(), unconfirmed: Vec::new() };
        s.prune(t);
        let live: Vec<String> = s.enrollments.iter().map(|e| e.serial.clone()).collect();
        for cert in s.devices.iter_mut().flat_map(|d| d.certs.iter_mut()) {
            if cert.state(t) == CertState::Pending && !live.contains(&cert.serial) {
                cert.revoked_at = Some(t);
                swept.orphans.push(cert.serial.clone());
            } else if cert.awaits_ca_revoke(t) {
                swept.unconfirmed.push(cert.serial.clone());
            }
        }
        Ok(swept)
    })
    .await
}
