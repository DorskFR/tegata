use uuid::Uuid;

use super::{
    AppRule, AppView, Caller, CallerDevice, EVERYONE, caller_device, clean_groups, normalize_host,
    resource,
};
use crate::app::App;
use crate::error::{ApiError, ApiResult};
use crate::model::{DeviceView, State};

impl App {
    pub fn own_host(&self) -> Option<String> {
        self.settings.public_url.host_str().and_then(normalize_host)
    }

    /// Why the caller's certificate cannot reach tegata under `state`, if it cannot.
    fn caller_shut_out(&self, state: &State, caller: &Caller) -> Option<String> {
        let own = self.own_host()?;
        let rule = state.apps.iter().find(|a| a.host == own);
        let allowed = rule.map(|r| r.groups.join(", ")).unwrap_or_default();
        match caller_device(state, caller, self.clock.now()) {
            CallerDevice::Unidentified => None,
            CallerDevice::Device { groups, .. } if rule.is_some_and(|r| r.admits(groups)) => None,
            CallerDevice::Device { .. } if allowed.is_empty() => {
                Some(format!("{own} would admit no device at all."))
            }
            CallerDevice::Device { name, .. } => Some(format!(
                "{own} would only admit {allowed}, and {name}, the device you are using, is in \
                 none of them."
            )),
            CallerDevice::Foreign if rule.is_some_and(AppRule::admits_everyone) => None,
            CallerDevice::Foreign => Some(format!(
                "This browser presents a certificate tegata did not issue, and those only pass \
                 apps open to {EVERYONE}, which {own} would no longer be."
            )),
        }
    }

    /// Applies `change`, refusing unless `confirmed` when it shuts the caller out of tegata.
    pub(crate) fn guarded<T>(
        &self,
        s: &mut State,
        caller: &Caller,
        confirmed: bool,
        change: impl FnOnce(&mut State) -> ApiResult<T>,
    ) -> ApiResult<T> {
        let was_in = self.caller_shut_out(s, caller).is_none();
        let out = change(s)?;
        if let Some(reason) = self.caller_shut_out(s, caller).filter(|_| was_in) {
            if !confirmed {
                return Err(ApiError::LockOut(format!(
                    "This would lock you out of tegata. {reason}"
                )));
            }
            tracing::warn!(%reason, "applied a change that locks the caller out of tegata");
        }
        Ok(out)
    }

    pub fn apps(&self) -> Vec<AppView> {
        let identities = self.identities.all();
        let mut apps: Vec<AppView> =
            self.db.read().apps.iter().map(|a| AppView::new(a, &identities)).collect();
        apps.sort_by(|a, b| a.host.cmp(&b.host));
        apps
    }

    pub async fn with_default_deny(self) -> anyhow::Result<Self> {
        if self.db.read().default_deny {
            return Ok(self);
        }
        let own = self.own_host();
        let migrated = self
            .db
            .update(|s| Ok::<_, anyhow::Error>(s.migrate_to_default_deny(own.as_deref())))
            .await?;
        if migrated {
            tracing::warn!(
                group = EVERYONE,
                "default deny: every device and every previously open app is now in this group"
            );
        }
        Ok(self)
    }

    pub fn groups(&self) -> Vec<String> {
        resource::groups(&self.db.read())
    }

    pub async fn add_app(&self, host: &str) -> ApiResult<AppView> {
        let host =
            normalize_host(host).ok_or_else(|| ApiError::bad_request("not a valid hostname"))?;
        let rule = AppRule {
            host,
            legacy_restricted: true,
            groups: Vec::new(),
            first_seen: None,
            last_seen: None,
        };
        resource::add(&self.db, &rule).await?;
        Ok(AppView::new(&rule, &self.identities.all()))
    }

    pub async fn set_app_rule(
        &self,
        caller: &Caller,
        confirmed: bool,
        host: &str,
        groups: &[String],
    ) -> ApiResult<AppView> {
        let mut rules = self.set_app_rules(caller, confirmed, &[host.to_owned()], groups).await?;
        Ok(rules.remove(0))
    }

    /// Gives every host in `hosts` the same rule, in one write.
    pub async fn set_app_rules(
        &self,
        caller: &Caller,
        confirmed: bool,
        hosts: &[String],
        groups: &[String],
    ) -> ApiResult<Vec<AppView>> {
        let mut wanted = Vec::new();
        for raw in hosts {
            let host = normalize_host(raw).ok_or(ApiError::NotFound)?;
            if !wanted.contains(&host) {
                wanted.push(host);
            }
        }
        if wanted.is_empty() {
            return Err(ApiError::bad_request("pick at least one app"));
        }
        let groups = clean_groups(groups)?;
        let rules = self
            .db
            .update(|s| {
                self.guarded(s, caller, confirmed, |s| resource::set_groups(s, &wanted, &groups))
            })
            .await?;
        for rule in &rules {
            tracing::info!(host = %rule.host, groups = ?rule.groups, "app rule changed");
        }
        let identities = self.identities.all();
        Ok(rules.iter().map(|r| AppView::new(r, &identities)).collect())
    }

    pub async fn remove_app(&self, host: &str) -> ApiResult<()> {
        let host = normalize_host(host).ok_or(ApiError::NotFound)?;
        if self.own_host().as_deref() == Some(host.as_str()) {
            return Err(ApiError::Conflict(format!(
                "{host} is tegata itself: removing it would close it to every device. Change its \
                 groups instead."
            )));
        }
        resource::remove(&self.db, &host).await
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
                    let d = s.devices.iter_mut().find(|d| d.id == id).ok_or(ApiError::NotFound)?;
                    d.groups.clone_from(&groups);
                    Ok(self.view(d))
                })
            })
            .await
    }
}
