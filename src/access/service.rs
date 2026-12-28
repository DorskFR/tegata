use std::collections::HashMap;

use time::OffsetDateTime;

use super::{AuthzDecision, DenyReason, resource};
use crate::app::App;
use crate::apps::{AppRule, normalize_host};
use crate::devices::{CertState, Seen};

const MAX_TRACKED_HOSTS: usize = 1000;

impl App {
    pub async fn authorize(
        &self,
        fingerprint: Option<&str>,
        host: Option<&str>,
        ip: Option<String>,
        user_agent: Option<String>,
    ) -> AuthzDecision {
        let Some(fingerprint) = fingerprint.map(str::to_ascii_lowercase) else {
            return AuthzDecision::Deny(DenyReason::NoCertificate);
        };
        let t = self.clock.now();
        let host = host.and_then(normalize_host);
        if let Some(host) = &host {
            let mut hosts = self.hosts_seen.lock().await;
            if hosts.len() < MAX_TRACKED_HOSTS || hosts.contains_key(host) {
                hosts.insert(host.clone(), t);
            }
        }
        let state = self.db.read();
        let rule = host.as_ref().and_then(|h| state.apps.iter().find(|a| &a.host == h));
        let found = state.devices.iter().find_map(|d| {
            d.certs.iter().find(|c| c.fingerprint_sha256 == fingerprint).map(|c| (d, c))
        });
        match found {
            Some((device, cert)) if cert.state(t) == CertState::Active => {
                self.seen
                    .lock()
                    .await
                    .insert(fingerprint, Seen { at: t, ip: ip.clone(), user_agent });
                if rule.is_none_or(|r| !r.admits(&device.groups)) {
                    tracing::info!(device = %device.name, ?host, ?ip, "device is not allowed on this app");
                    return AuthzDecision::Deny(DenyReason::NotAllowed {
                        device: device.name.clone(),
                        host: host.unwrap_or_else(|| "(unknown host)".into()),
                    });
                }
                AuthzDecision::Allow { device: device.name.clone(), groups: device.groups.clone() }
            }
            Some((device, cert)) => {
                tracing::warn!(device = %device.name, serial = %cert.serial, ?ip, state = ?cert.state(t), "rejected a certificate that is no longer valid");
                AuthzDecision::Deny(DenyReason::NoLongerValid { device: device.name.clone() })
            }
            None => {
                if let Some(retired) =
                    state.retired.iter().find(|r| r.fingerprint_sha256 == fingerprint)
                {
                    tracing::warn!(device = %retired.device_name, serial = %retired.serial, ?ip, "rejected a certificate of a deleted device");
                    return AuthzDecision::Deny(DenyReason::NoLongerValid {
                        device: retired.device_name.clone(),
                    });
                }
                if let Some(identity) = self.identities.find(&fingerprint) {
                    if identity.admits(host.as_deref(), rule) {
                        tracing::debug!(identity = %identity.name, ?host, ?ip, "allowed a service identity");
                        return AuthzDecision::Allow { device: identity.name, groups: Vec::new() };
                    }
                    tracing::info!(identity = %identity.name, ?host, ?ip, "service identity is not allowed on this app");
                    return AuthzDecision::Deny(DenyReason::NotAllowed {
                        device: identity.name,
                        host: host.unwrap_or_default(),
                    });
                }
                if self.settings.authz_allow_unknown && rule.is_some_and(AppRule::admits_everyone) {
                    return AuthzDecision::AllowUnknown;
                }
                tracing::warn!(%fingerprint, ?ip, "rejected an unknown certificate");
                AuthzDecision::Deny(DenyReason::Unknown)
            }
        }
    }

    pub async fn flush_seen(&self) -> anyhow::Result<()> {
        let seen = std::mem::take(&mut *self.seen.lock().await);
        let hosts = std::mem::take(&mut *self.hosts_seen.lock().await);
        if seen.is_empty() && hosts.is_empty() {
            return Ok(());
        }
        let written = resource::record_seen(&self.db, &seen, &hosts).await;
        if written.is_err() {
            self.keep_for_next_flush(seen, hosts).await;
        }
        written
    }

    /// Puts sightings that were not stored back beside those that came in meanwhile.
    async fn keep_for_next_flush(
        &self,
        seen: HashMap<String, Seen>,
        hosts: HashMap<String, OffsetDateTime>,
    ) {
        let mut newer = self.seen.lock().await;
        for (fingerprint, old) in seen {
            newer.entry(fingerprint).or_insert(old);
        }
        drop(newer);
        let mut newer = self.hosts_seen.lock().await;
        for (host, old) in hosts {
            if newer.len() >= MAX_TRACKED_HOSTS {
                break;
            }
            newer.entry(host).or_insert(old);
        }
    }
}
