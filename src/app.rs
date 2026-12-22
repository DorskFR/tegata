use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use time::{Duration, OffsetDateTime};
use tokio::sync::Mutex;
use url::Url;

use crate::account::Auth;
use crate::apps::{AppRule, normalize_host};
use crate::ca::Ca;
use crate::clock::SharedClock;
use crate::db::Db;
use crate::devices::{CertState, Seen};
use crate::identities::Identities;
use crate::kube::ConfigMapWriter;
use crate::util::Attempts;

pub struct Settings {
    pub public_url: Url,
    pub rp_name: String,
    pub default_validity_days: u32,
    pub max_validity_days: u32,
    pub validity_presets: Vec<u32>,
    pub expiring_days: u32,
    pub stale_days: u32,
    pub enrollment_minutes: u32,
    pub session_hours: u32,
    pub authz_allow_unknown: bool,
    pub extra_ca_pem: Vec<String>,
    pub extra_crl_pem: Vec<String>,
    pub setup_token: String,
    /// Oldest state `/authz`, the admin API and readiness accept before refusing.
    pub max_state_age: std::time::Duration,
    /// Proxies in front of Envoy that append to `X-Forwarded-For`.
    pub trusted_hops: usize,
    pub feedback_url: Option<Url>,
}

impl Settings {
    pub fn origin(&self) -> String {
        self.public_url.origin().ascii_serialization()
    }

    pub fn feedback_origin(&self) -> Option<String> {
        self.feedback_url.as_ref().map(|u| u.origin().ascii_serialization())
    }

    pub fn secure_cookies(&self) -> bool {
        self.public_url.scheme() == "https"
    }
}

pub struct App {
    pub settings: Settings,
    pub db: Arc<Db>,
    pub ca: Arc<dyn Ca>,
    pub auth: Auth,
    pub trust: Option<ConfigMapWriter>,
    pub identities: Identities,
    pub clock: SharedClock,
    /// Look-ups of enrollment links, which need no certificate.
    pub enroll_lookups: Attempts,
    seen: Mutex<HashMap<String, Seen>>,
    hosts_seen: Mutex<HashMap<String, OffsetDateTime>>,
    publish_lock: Mutex<()>,
}

const MAX_TRACKED_HOSTS: usize = 1000;

pub type AppState = Arc<App>;

pub enum AuthzDecision {
    Allow { device: String },
    AllowUnknown,
    Deny(DenyReason),
}

pub enum DenyReason {
    NoCertificate,
    NotAllowed { device: String, host: String },
    NoLongerValid { device: String },
    Unknown,
}

impl App {
    pub fn new(
        settings: Settings,
        db: Arc<Db>,
        ca: Arc<dyn Ca>,
        auth: Auth,
        trust: Option<ConfigMapWriter>,
        identities: Identities,
        clock: SharedClock,
    ) -> Self {
        Self {
            enroll_lookups: Attempts::with_limits(clock.clone(), 60, Duration::minutes(1), 10_000),
            settings,
            db,
            ca,
            auth,
            trust,
            identities,
            clock,
            seen: Mutex::new(HashMap::new()),
            hosts_seen: Mutex::new(HashMap::new()),
            publish_lock: Mutex::new(()),
        }
    }

    pub async fn trust_bundle(&self) -> anyhow::Result<BTreeMap<String, String>> {
        let mut ca = self.ca.ca_pem().trim().to_owned();
        for extra in &self.settings.extra_ca_pem {
            ca.push('\n');
            ca.push_str(extra.trim());
        }
        let mut crl = self.ca.crl_pem().await?.trim().to_owned();
        for extra in &self.settings.extra_crl_pem {
            crl.push('\n');
            crl.push_str(extra.trim());
        }
        ca.push('\n');
        crl.push('\n');
        Ok(BTreeMap::from([("ca.crt".to_owned(), ca), ("ca.crl".to_owned(), crl)]))
    }

    pub async fn publish_trust(&self) -> anyhow::Result<()> {
        let Some(writer) = &self.trust else { return Ok(()) };
        let _guard = self.publish_lock.lock().await;
        let bundle = self.trust_bundle().await?;
        if let Some(published) = writer.current("ca.crl").await?
            && bundle.get("ca.crl").is_some_and(|crl| crate::kube::older_crl(crl, &published))
        {
            tracing::info!("kept the published CRL, it is newer than the one fetched");
            return Ok(());
        }
        writer.apply(&bundle).await
    }

    pub async fn refresh_crl(&self) -> anyhow::Result<()> {
        self.ca.refresh_crl().await?;
        self.publish_trust().await
    }

    /// Whether the state is recent enough to decide on; past `max_state_age` revocations
    /// made on other replicas may be missing.
    pub fn state_is_fresh(&self) -> bool {
        self.db.state_age() <= self.settings.max_state_age
    }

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
                AuthzDecision::Allow { device: device.name.clone() }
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
                        return AuthzDecision::Allow { device: identity.name };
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
        self.db
            .update(|s| {
                for (host, at) in &hosts {
                    match s.apps.iter_mut().find(|a| &a.host == host) {
                        Some(app) => {
                            if app.last_seen.is_none_or(|old| old < *at) {
                                app.last_seen = Some(*at);
                            }
                            app.first_seen.get_or_insert(*at);
                        }
                        None => s.apps.push(AppRule {
                            host: host.clone(),
                            legacy_restricted: true,
                            groups: Vec::new(),
                            first_seen: Some(*at),
                            last_seen: Some(*at),
                        }),
                    }
                }
                for d in &mut s.devices {
                    let latest = d
                        .certs
                        .iter()
                        .filter_map(|c| seen.get(&c.fingerprint_sha256))
                        .max_by_key(|s| s.at);
                    if let Some(latest) = latest
                        && d.last_seen.as_ref().is_none_or(|old| old.at < latest.at)
                    {
                        d.last_seen = Some(latest.clone());
                    }
                }
                Ok::<_, anyhow::Error>(())
            })
            .await
    }
}
