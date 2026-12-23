use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::access::ServiceIdentity;

/// The group the default-deny migration gives every existing device and open app.
pub const EVERYONE: &str = "everyone";

/// A hostname behind the gateway. Only devices sharing one of `groups` pass.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppRule {
    pub host: String,
    /// Always true once migrated, so tegata < 0.13 replicas deny like this one.
    #[serde(rename = "restricted", default)]
    pub legacy_restricted: bool,
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(with = "time::serde::rfc3339::option", default)]
    pub first_seen: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option", default)]
    pub last_seen: Option<OffsetDateTime>,
}

impl AppRule {
    pub fn admits(&self, groups: &[String]) -> bool {
        groups.iter().any(|g| self.groups.contains(g))
    }

    pub fn admits_everyone(&self) -> bool {
        self.groups.iter().any(|g| g == EVERYONE)
    }
}

/// An app as the API shows it.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[cfg_attr(test, ts(rename = "App"))]
pub struct AppView {
    pub host: String,
    pub groups: Vec<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[cfg_attr(test, ts(type = "string | null"))]
    pub first_seen: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[cfg_attr(test, ts(type = "string | null"))]
    pub last_seen: Option<OffsetDateTime>,
    /// Service identities that list this host, and so reach it whatever its groups.
    pub identities: Vec<String>,
}

impl AppView {
    pub fn new(r: &AppRule, identities: &[ServiceIdentity]) -> Self {
        Self {
            host: r.host.clone(),
            groups: r.groups.clone(),
            first_seen: r.first_seen,
            last_seen: r.last_seen,
            identities: identities
                .iter()
                .filter(|i| i.names_host(&r.host))
                .map(|i| i.name.clone())
                .collect(),
        }
    }
}
