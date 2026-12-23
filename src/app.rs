use std::collections::HashMap;
use std::sync::Arc;

use time::{Duration, OffsetDateTime};
use tokio::sync::Mutex;
use url::Url;

use crate::access::Identities;
use crate::account::Auth;
use crate::clock::SharedClock;
use crate::db::Db;
use crate::devices::Seen;
use crate::trust::ConfigMapWriter;
use crate::trust::ca::Ca;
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
    pub(crate) seen: Mutex<HashMap<String, Seen>>,
    pub(crate) hosts_seen: Mutex<HashMap<String, OffsetDateTime>>,
    pub(crate) publish_lock: Mutex<()>,
}

pub type AppState = Arc<App>;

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

    /// Whether the state is recent enough to decide on; past `max_state_age` revocations
    /// made on other replicas may be missing.
    pub fn state_is_fresh(&self) -> bool {
        self.db.state_age() <= self.settings.max_state_age
    }
}
