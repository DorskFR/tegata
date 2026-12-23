use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::link::LinkToken;
use super::{Download, Enrollment, EnrollmentRecord, bundle, resource};
use crate::app::App;
use crate::devices::CertRecord;
use crate::error::{ApiError, ApiResult};
use crate::util::{password, random_token};

impl App {
    pub async fn enrollment_info(&self, token: &str) -> Option<(String, OffsetDateTime)> {
        resource::find(&self.db, &self.clock, token).await
    }

    /// A certificate for a device, waiting to be installed through the link that comes with it.
    pub(crate) async fn issue_pending(
        &self,
        device_id: Uuid,
        name: &str,
        validity: Duration,
    ) -> ApiResult<(CertRecord, EnrollmentRecord, Enrollment)> {
        let latest = self.ca.not_after() - Duration::minutes(5) - self.clock.now();
        let issued = self.ca.issue(name, validity.min(latest)).await?;
        let password = password();
        let p12 = bundle::pkcs12(&issued, name, &password)?;
        let mobileconfig = bundle::mobileconfig(device_id, name, &p12);
        let expires_at =
            self.clock.now() + Duration::minutes(i64::from(self.settings.enrollment_minutes));
        let token = random_token();
        let link_token = LinkToken::new(&token);
        let record = CertRecord {
            serial: issued.serial.clone(),
            fingerprint_sha256: issued.fingerprint(),
            not_before: issued.not_before,
            not_after: issued.not_after,
            enrollment_expires_at: Some(expires_at),
            enrolled_at: None,
            revoked_at: None,
            ca_revoked_at: None,
            superseded: false,
            installed_by: None,
        };
        let link = EnrollmentRecord {
            token_hash: link_token.id().to_owned(),
            device_id,
            device_name: name.to_owned(),
            p12_base64: link_token.seal("p12", &issued.serial, &p12)?,
            mobileconfig: link_token.seal(
                "mobileconfig",
                &issued.serial,
                mobileconfig.as_bytes(),
            )?,
            serial: issued.serial,
            expires_at,
        };
        let url = self
            .settings
            .public_url
            .join(&format!("enroll/{token}"))
            .map_err(|e| ApiError::Internal(e.into()))?;
        let serial = record.serial.clone();
        Ok((record, link, Enrollment { serial, url: url.to_string(), password, expires_at }))
    }

    /// Hands out the bundle once, marks the cert installed and retires the one it replaces.
    pub async fn download(&self, token: &str, kind: &Download) -> ApiResult<(Vec<u8>, String)> {
        let resource::Taken { link, bundle, superseded } =
            resource::take(&self.db, &self.clock, token).await?;
        tracing::info!(device = %link.device_name, serial = %link.serial, "certificate downloaded");
        let bundle = match kind {
            Download::Profile => bundle.mobileconfig,
            Download::Pkcs12 => bundle.p12,
        };
        self.revoke_serials(&superseded).await;
        Ok((bundle, link.device_name))
    }
}
