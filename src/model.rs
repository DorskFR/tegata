use kagi::Passkey;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::apps::{AppRule, EVERYONE};
use crate::devices::{Device, RetiredCert};
use crate::enroll::EnrollmentRecord;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct State {
    #[serde(default)]
    pub devices: Vec<Device>,
    #[serde(default)]
    pub passkeys: Vec<PasskeyRecord>,
    #[serde(default)]
    pub apps: Vec<AppRule>,
    #[serde(default)]
    pub sessions: Vec<SessionRecord>,
    #[serde(default)]
    pub enrollments: Vec<EnrollmentRecord>,
    /// Certs of deleted devices, kept until they expire so they stay refused.
    #[serde(default)]
    pub retired: Vec<RetiredCert>,
    #[serde(default)]
    pub ceremonies: Vec<crate::ceremonies::CeremonyRecord>,
    #[serde(default)]
    pub default_deny: bool,
}

impl State {
    /// Turns apps open to every device into apps open to `everyone`, and puts every device
    /// in it, so access is unchanged. Once only: later devices get groups explicitly.
    pub fn migrate_to_default_deny(&mut self, own_host: Option<&str>) -> bool {
        if self.default_deny {
            return false;
        }
        let everyone = EVERYONE.to_owned();
        if let Some(own) = own_host
            && !self.apps.iter().any(|a| a.host == own)
        {
            self.apps.push(AppRule {
                host: own.to_owned(),
                legacy_restricted: false,
                groups: Vec::new(),
                first_seen: None,
                last_seen: None,
            });
        }
        for app in &mut self.apps {
            if !app.legacy_restricted {
                app.groups = vec![everyone.clone()];
            }
            app.legacy_restricted = true;
        }
        for d in &mut self.devices {
            if !d.groups.contains(&everyone) {
                d.groups.push(everyone.clone());
                d.groups.sort();
            }
        }
        self.default_deny = true;
        true
    }
}

impl State {
    pub fn prune(&mut self, now: OffsetDateTime) {
        self.sessions.retain(|s| s.expires_at > now);
        self.enrollments.retain(|e| e.expires_at > now);
        self.retired.retain(|r| r.not_after > now);
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SessionRecord {
    pub token_hash: String,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    /// The passkey that signed in; deleting it ends the session.
    #[serde(default)]
    pub passkey_id: Option<Uuid>,
    #[serde(with = "time::serde::rfc3339::option", default)]
    pub authenticated_at: Option<OffsetDateTime>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PasskeyRecord {
    pub id: Uuid,
    pub name: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option", default)]
    pub last_used_at: Option<OffsetDateTime>,
    /// The passkey whose session added this one.
    #[serde(default)]
    pub added_by: Option<Uuid>,
    pub passkey: Passkey,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_deny_keeps_existing_access_and_runs_once() {
        let legacy = serde_json::json!({
            "apps": [
                {"host": "media.example.com", "restricted": false, "groups": ["stale"]},
                {"host": "nas.example.com", "restricted": true, "groups": ["admin"]}
            ],
            "devices": [{
                "id": Uuid::nil(), "name": "phone", "owner": "", "groups": ["admin"],
                "created_at": "2026-01-01T00:00:00Z", "certs": [], "last_seen": null
            }]
        });
        let mut state: State = serde_json::from_value(legacy).unwrap();
        assert!(state.migrate_to_default_deny(Some("tegata.example.com")));

        let groups = |host: &str| {
            state.apps.iter().find(|a| a.host == host).map(|a| a.groups.clone()).unwrap()
        };
        assert_eq!(groups("media.example.com"), ["everyone"]);
        assert_eq!(groups("nas.example.com"), ["admin"]);
        assert_eq!(groups("tegata.example.com"), ["everyone"]);
        assert_eq!(state.devices[0].groups, ["admin", "everyone"]);
        assert!(state.apps.iter().all(|a| a.admits(&state.devices[0].groups)));

        let stored = serde_json::to_value(&state).unwrap();
        assert!(
            stored["apps"].as_array().unwrap().iter().all(|a| a["restricted"] == true),
            "older replicas read every app as restricted"
        );

        let mut reloaded: State = serde_json::from_value(stored).unwrap();
        reloaded.devices[0].groups = vec!["tonbo".into()];
        assert!(!reloaded.migrate_to_default_deny(Some("tegata.example.com")));
        assert_eq!(reloaded.devices[0].groups, ["tonbo"], "later devices keep their groups");
    }
}
