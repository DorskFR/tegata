use time::Duration;
use uuid::Uuid;

use super::{Created, Device, DeviceView, resource};
use crate::app::App;
use crate::apps::{Caller, clean_groups};
use crate::error::{ApiError, ApiResult};

fn clean_label(raw: &str, what: &str, required: bool) -> ApiResult<String> {
    let value = raw.trim();
    if required && value.is_empty() {
        return Err(ApiError::bad_request(format!("{what} is required")));
    }
    if value.chars().count() > 64 {
        return Err(ApiError::bad_request(format!("{what} is longer than 64 characters")));
    }
    if value.chars().any(|c| c.is_control() || r#"/\,=+"<>;#"#.contains(c)) {
        return Err(ApiError::bad_request(format!(
            "{what} contains a character that is not allowed"
        )));
    }
    Ok(value.to_owned())
}

impl App {
    pub fn expiring(&self) -> Duration {
        Duration::days(i64::from(self.settings.expiring_days))
    }

    pub fn view(&self, device: &Device) -> DeviceView {
        let t = self.clock.now();
        let view = DeviceView::new(device, t, self.expiring());
        match self.settings.stale_days {
            0 => view,
            days => view.with_staleness(device, t, Duration::days(i64::from(days))),
        }
    }

    pub fn devices(&self) -> Vec<DeviceView> {
        let mut devices: Vec<_> = self.db.read().devices.iter().map(|d| self.view(d)).collect();
        devices.sort_by_key(|d| d.name.to_lowercase());
        devices
    }

    fn validity(&self, days: Option<u32>) -> ApiResult<Duration> {
        let days = days.unwrap_or(self.settings.default_validity_days);
        if days == 0 || days > self.settings.max_validity_days {
            return Err(ApiError::bad_request(format!(
                "validity must be between 1 and {} days",
                self.settings.max_validity_days
            )));
        }
        Ok(Duration::days(i64::from(days)))
    }

    pub async fn create_device(
        &self,
        name: &str,
        owner: &str,
        groups: &[String],
        validity_days: Option<u32>,
    ) -> ApiResult<Created> {
        let name = clean_label(name, "name", true)?;
        let owner = clean_label(owner, "owner", false)?;
        let groups = clean_groups(groups)?;
        let validity = self.validity(validity_days)?;
        resource::check_name_is_free(&self.db.read(), &name)?;
        let id = Uuid::new_v4();
        let (record, link, enrollment) = self.issue_pending(id, &name, validity).await?;
        let serial = record.serial.clone();
        let device = Device {
            id,
            name,
            owner,
            groups,
            created_at: self.clock.now(),
            certs: vec![record],
            last_seen: None,
        };
        match resource::add(&self.db, &self.clock, device, &link).await {
            Ok(device) => {
                tracing::info!(device = %device.name, serial = %serial, "device created");
                Ok(Created { device: self.view(&device), enrollment })
            }
            Err(err) => {
                self.ca.revoke(&serial).await?;
                Err(err)
            }
        }
    }

    /// Issues a replacement; the current cert stays valid until the new one is downloaded.
    pub async fn rotate(&self, id: Uuid, validity_days: Option<u32>) -> ApiResult<Created> {
        let validity = self.validity(validity_days)?;
        let device = resource::find(&self.db, id)?;
        self.replace_pending(&device, validity).await
    }

    /// A fresh link for a device whose install has not happened yet.
    pub async fn new_enrollment(&self, id: Uuid) -> ApiResult<Created> {
        let device = resource::find(&self.db, id)?;
        let pending = device
            .pending_cert(self.clock.now())
            .ok_or_else(|| ApiError::Conflict("nothing is waiting to be installed".into()))?;
        let validity = pending.not_after - pending.not_before;
        self.replace_pending(&device, validity).await
    }

    async fn replace_pending(&self, device: &Device, validity: Duration) -> ApiResult<Created> {
        let (record, link, enrollment) =
            self.issue_pending(device.id, &device.name, validity).await?;
        let (device, stale) =
            resource::replace_pending(&self.db, &self.clock, device.id, &record, &link).await?;
        let view = self.view(&device);
        self.revoke_serials(&stale).await;
        Ok(Created { device: view, enrollment })
    }

    pub async fn revoke_device(&self, id: Uuid) -> ApiResult<DeviceView> {
        let (device, serials) = resource::revoke(&self.db, &self.clock, id).await?;
        let view = self.view(&device);
        tracing::info!(device = %view.name, ?serials, "device revoked");
        self.revoke_serials(&serials).await;
        Ok(resource::find(&self.db, id).map_or(view, |d| self.view(&d)))
    }

    pub async fn delete_device(&self, id: Uuid) -> ApiResult<()> {
        resource::remove(&self.db, &self.clock, id).await
    }

    pub async fn set_device_groups(
        &self,
        caller: &Caller,
        confirmed: bool,
        id: Uuid,
        groups: &[String],
    ) -> ApiResult<DeviceView> {
        let groups = clean_groups(groups)?;
        self.db
            .update(|s| {
                self.guarded(s, caller, confirmed, |s| {
                    resource::set_groups(s, id, &groups).map(|d| self.view(&d))
                })
            })
            .await
    }

    /// Revokes each serial at the CA and records which ones it confirmed; the sweep
    /// retries the rest, so callers never fail on it.
    pub(crate) async fn revoke_serials(&self, serials: &[String]) {
        let mut confirmed = Vec::new();
        for serial in serials {
            match self.ca.revoke(serial).await {
                Ok(()) => confirmed.push(serial.clone()),
                Err(err) => {
                    tracing::error!(%serial, error = ?err, "revoking at the CA failed, the sweep retries it");
                }
            }
        }
        if confirmed.is_empty() {
            return;
        }
        let t = self.clock.now();
        let recorded = resource::record_ca_revocations(&self.db, &confirmed, t).await;
        if let Err(err) = recorded {
            tracing::error!(error = ?err, "recording CA revocations failed, the sweep retries them");
        }
        if let Err(err) = self.publish_trust().await {
            tracing::error!(error = ?err, "publishing the CRL after a revocation failed");
        }
    }

    /// Revokes certs whose install link expired or was lost in a restart, and retries
    /// revocations the CA has not confirmed.
    pub async fn sweep(&self) -> anyhow::Result<()> {
        let t = self.clock.now();
        let resource::Swept { mut orphans, mut unconfirmed } = resource::sweep(&self.db, t).await?;
        if !orphans.is_empty() {
            tracing::info!(?orphans, "revoked certificates that were never installed");
        }
        if !unconfirmed.is_empty() {
            tracing::warn!(?unconfirmed, "retrying revocations the CA has not confirmed");
        }
        orphans.append(&mut unconfirmed);
        self.revoke_serials(&orphans).await;
        self.flush_seen().await
    }
}
