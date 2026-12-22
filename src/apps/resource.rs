use super::AppRule;
use crate::db::Db;
use crate::error::{ApiError, ApiResult};
use crate::model::State;

/// Every group a device or an app has, sorted.
pub fn groups(state: &State) -> Vec<String> {
    let mut all: Vec<String> = state
        .devices
        .iter()
        .flat_map(|d| d.groups.iter())
        .chain(state.apps.iter().flat_map(|a| a.groups.iter()))
        .cloned()
        .collect();
    all.sort();
    all.dedup();
    all
}

pub async fn add(db: &Db, rule: &AppRule) -> ApiResult<()> {
    db.update(|s| {
        if s.apps.iter().any(|a| a.host == rule.host) {
            return Err(ApiError::Conflict(format!("{} is already listed", rule.host)));
        }
        s.apps.push(rule.clone());
        Ok(())
    })
    .await
}

pub async fn remove(db: &Db, host: &str) -> ApiResult<()> {
    db.update(|s| {
        let before = s.apps.len();
        s.apps.retain(|a| a.host != host);
        if s.apps.len() == before { Err(ApiError::NotFound) } else { Ok(()) }
    })
    .await
}

pub fn set_groups(s: &mut State, hosts: &[String], groups: &[String]) -> ApiResult<Vec<AppRule>> {
    let mut changed = Vec::new();
    for host in hosts {
        let app = s.apps.iter_mut().find(|a| &a.host == host).ok_or(ApiError::NotFound)?;
        app.legacy_restricted = true;
        app.groups = groups.to_vec();
        changed.push(app.clone());
    }
    Ok(changed)
}
