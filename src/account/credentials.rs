use std::future::{Future, ready};
use std::sync::OnceLock;

use kagi::{CredentialStore, Passkey, Removal, Stored, StoredPasskey};
use uuid::Uuid;

use super::{PasskeyRecord, SessionRecord, resource};
use crate::app::App;
use crate::error::{ApiError, ApiResult};

/// The admin's passkeys in the shared state, as kagi sees them.
pub struct Passkeys<'a> {
    pub app: &'a App,
    /// Whoever adds or removes a passkey; neither works without one.
    pub session: Option<&'a SessionRecord>,
    /// The passkey as its sign-in changed it, for the write that opens the session.
    pub used: OnceLock<Passkey>,
}

fn stored(record: &PasskeyRecord) -> Stored<Passkeys<'_>> {
    StoredPasskey { id: record.id, user: (), passkey: record.passkey.clone() }
}

impl CredentialStore for Passkeys<'_> {
    type User = ();
    type PasskeyId = Uuid;
    type Error = ApiError;

    fn user_handle(&self, (): &()) -> Uuid {
        self.app.auth.user_id
    }

    fn passkeys(&self, (): &()) -> impl Future<Output = ApiResult<Vec<Stored<Self>>>> + Send {
        ready(Ok(self.app.db.read().passkeys.iter().map(stored).collect()))
    }

    fn find(
        &self,
        credential_id: &[u8],
    ) -> impl Future<Output = ApiResult<Option<Stored<Self>>>> + Send {
        let state = self.app.db.read();
        let found = state.passkeys.iter().find(|p| p.passkey.cred_id().as_slice() == credential_id);
        ready(Ok(found.map(stored)))
    }

    async fn add(&self, (): &(), passkey: &Passkey, label: &str) -> ApiResult<Uuid> {
        let session = self.session.ok_or(ApiError::Unauthorized)?;
        let id = Uuid::new_v4();
        let record = PasskeyRecord {
            id,
            name: label.to_owned(),
            created_at: self.app.clock.now(),
            last_used_at: None,
            added_by: session.passkey_id,
            passkey: passkey.clone(),
        };
        resource::add_passkey(&self.app.db, &self.app.clock, &record, session).await?;
        Ok(id)
    }

    fn update(&self, _: &Uuid, passkey: &Passkey) -> impl Future<Output = ApiResult<()>> + Send {
        self.used.get_or_init(|| passkey.clone());
        ready(Ok(()))
    }

    async fn remove(&self, (): &(), id: &Uuid, keep_last: bool) -> ApiResult<Removal> {
        let session = self.session.ok_or(ApiError::Unauthorized)?;
        resource::remove_passkey(&self.app.db, &self.app.clock, *id, keep_last, session).await
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::super::cookies;
    use super::super::resource::{SignIn, counter, sign_in};
    use super::*;

    fn with_counter(passkey: &Passkey, counter: u64) -> Passkey {
        let mut value = serde_json::to_value(passkey).unwrap();
        value["cred"]["counter"] = counter.into();
        serde_json::from_value(value).unwrap()
    }

    #[tokio::test]
    async fn the_stored_counter_never_goes_back_and_a_credential_is_stored_once() {
        let dir = std::env::temp_dir().join(format!("tegata-auth-{}", Uuid::new_v4()));
        let cli = crate::config::Cli::parse_from([
            "tegata",
            "--public-url",
            "https://tegata.test",
            "--backend",
            "memory",
            "--data-dir",
            dir.to_str().unwrap(),
            "--setup-token",
            "setup",
        ]);
        let app = cli.build().await.unwrap();
        app.open_session(1).await.unwrap();
        let session = app.db.read().sessions[0].clone();
        let store = app.passkeys(Some(&session));
        let fixture: Passkey =
            serde_json::from_str(include_str!("../../tests/fixtures/passkey.json")).unwrap();
        let id = store.add(&(), &with_counter(&fixture, 10), "key").await.unwrap();
        let stored = || counter(&app.db.read().passkeys[0].passkey);

        for (used, opened, after) in
            [(Some(3), false, 10), (Some(10), false, 10), (None, false, 10), (Some(11), true, 11)]
        {
            let used = used.map(|n| with_counter(&fixture, n));
            let answer = sign_in(&app.db, &app.clock, id, used.as_ref(), &session).await.unwrap();
            assert_eq!(matches!(answer, SignIn::Opened(_)), opened, "after {after}");
            assert_eq!(stored(), after, "a stale replica cannot roll the counter back");
        }

        assert_eq!(
            cookies::new_session(&app.settings, "token".into()).to_string(),
            "tegata_session=token; HttpOnly; SameSite=Strict; Secure; Path=/; Max-Age=43200"
        );

        let again = store.add(&(), &fixture, "copy").await;
        assert!(matches!(again, Err(ApiError::Conflict(_))), "{again:?}");
        assert_eq!(app.db.read().passkeys.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
