use std::collections::HashMap;

use time::OffsetDateTime;

use crate::apps::AppRule;
use crate::db::Db;
use crate::devices::Seen;

/// Notes when each certificate and host was last seen; hosts asked for the first time are listed.
pub async fn record_seen(
    db: &Db,
    seen: &HashMap<String, Seen>,
    hosts: &HashMap<String, OffsetDateTime>,
) -> anyhow::Result<()> {
    db.update(|s| {
        for (host, at) in hosts {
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
            let latest =
                d.certs.iter().filter_map(|c| seen.get(&c.fingerprint_sha256)).max_by_key(|s| s.at);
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
