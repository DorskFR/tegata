use std::net::IpAddr;
use std::sync::{Arc, OnceLock};
use std::time::SystemTime;

use kagi::{
    Account, CreationChallengeResponse, Kagi, PasskeyRole, Proof, PublicKeyCredential,
    RegisterPublicKeyCredential, RequestChallengeResponse, Settings,
};
use time::Duration;
use url::Url;
use uuid::Uuid;

use super::ceremonies::{LIMITS, SharedCeremonies};
use super::credentials::Passkeys;
use super::resource::SignIn;
use super::{PasskeyRecord, PasskeyView, SessionRecord, resource};
use crate::app::App;
use crate::clock::SharedClock;
use crate::db::Db;
use crate::error::{ApiError, ApiResult};
use crate::util::{Attempts, random_token, sha256_hex};

pub const CHALLENGE_TTL: Duration = Duration::minutes(5);
/// Adding or removing a passkey needs a sign-in this recent, so a session cookie alone is not
/// enough.
pub const STEP_UP: std::time::Duration = std::time::Duration::from_mins(5);
const ADMIN: &str = "admin";
const SETUP: &str = "setup";

pub struct Auth {
    kagi: Kagi<(), SharedCeremonies>,
    pub(super) user_id: Uuid,
    pub(crate) failures: Attempts,
}

impl Auth {
    pub fn new(
        public_url: &Url,
        rp_name: &str,
        db: Arc<Db>,
        clock: SharedClock,
    ) -> anyhow::Result<Self> {
        let decoy_key: [u8; 32] = rand::random();
        let settings =
            Settings { step_up: STEP_UP, ..Settings::new(public_url, rp_name, &decoy_key) };
        Ok(Self {
            kagi: Kagi::new(settings, SharedCeremonies::new(db, LIMITS, clock.clone()))?,
            user_id: Uuid::new_v5(&Uuid::NAMESPACE_URL, public_url.as_str().as_bytes()),
            failures: Attempts::new(clock),
        })
    }
}

fn no_ceremony() -> ApiError {
    ApiError::bad_request("no passkey ceremony in progress")
}

fn passkey_name(name: &str) -> ApiResult<&str> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 64 {
        return Err(ApiError::bad_request("give the passkey a name of up to 64 characters"));
    }
    Ok(name)
}

fn step_up_refused() -> ApiError {
    ApiError::Forbidden("sign out and sign in again with a passkey first".into())
}

fn refused(err: kagi::Error) -> ApiError {
    use kagi::Error;
    match err {
        Error::TooMany { retry_after } => ApiError::TooManyRequests(format!(
            "too many sign-in attempts, try again in {}s",
            retry_after.as_secs()
        )),
        Error::Busy => ApiError::TooManyRequests("too many sign-in attempts, try again".into()),
        Error::Ceremony | Error::Purpose | Error::Binding => {
            ApiError::bad_request("passkey ceremony expired, try again")
        }
        Error::Rejected { .. } | Error::Cloned { .. } => {
            ApiError::Forbidden("passkey was not accepted".into())
        }
        Error::StepUp => step_up_refused(),
        Error::Duplicate => ApiError::Conflict("this passkey is already registered".into()),
        Error::LastCredential => ApiError::Conflict("the last passkey cannot be removed".into()),
        Error::NotFound => ApiError::NotFound,
        Error::Store(err) => match err.downcast::<ApiError>() {
            Ok(err) => *err,
            Err(err) => ApiError::Internal(anyhow::anyhow!("{err}")),
        },
        other => ApiError::Internal(anyhow::anyhow!("{other}")),
    }
}

impl App {
    pub(super) const fn passkeys<'a>(&'a self, session: Option<&'a SessionRecord>) -> Passkeys<'a> {
        Passkeys { app: self, session, used: OnceLock::new() }
    }

    pub fn setup_required(&self) -> bool {
        self.db.read().passkeys.is_empty()
    }

    pub fn passkey_views(&self) -> Vec<PasskeyView> {
        self.db.read().passkeys.iter().map(PasskeyView::from).collect()
    }

    fn throttle(&self, address: Option<IpAddr>) -> ApiResult<()> {
        if self.auth.failures.blocked(address) {
            return Err(ApiError::TooManyRequests(
                "too many failed attempts, try again later".into(),
            ));
        }
        Ok(())
    }

    fn count_failure(&self, address: Option<IpAddr>, err: &kagi::Error) {
        match err {
            kagi::Error::Rejected { .. } => tracing::warn!(?address, "passkey ceremony rejected"),
            kagi::Error::Cloned { .. } => tracing::warn!(
                ?address,
                "passkey signature counter went backwards, the key may have been cloned"
            ),
            _ => return,
        }
        self.auth.failures.record(address);
    }

    /// Refused on a state too old to decide on: the session may have ended on another replica.
    async fn session_is_live(&self, token_hash: &str) -> ApiResult<bool> {
        let live = resource::session_is_live(&self.db, &self.clock, token_hash).await;
        if !self.state_is_fresh() {
            tracing::error!(age = ?self.db.state_age(), "refusing sessions: the state could not be reloaded");
            return Err(ApiError::Unavailable(
                "tegata cannot reach its storage right now, try again shortly".into(),
            ));
        }
        Ok(live)
    }

    async fn signed_in(&self, token: Option<&str>) -> ApiResult<SessionRecord> {
        let hash = sha256_hex(token.ok_or(ApiError::Unauthorized)?.as_bytes());
        if !self.session_is_live(&hash).await? {
            return Err(ApiError::Unauthorized);
        }
        resource::session(&self.db, &hash).ok_or(ApiError::Unauthorized)
    }

    fn require_step_up(&self, session: &SessionRecord) -> ApiResult<()> {
        let age = |at: time::OffsetDateTime| (self.clock.now() - at).unsigned_abs();
        if session.authenticated_at.is_some_and(|at| age(at) <= STEP_UP) {
            Ok(())
        } else {
            Err(step_up_refused())
        }
    }

    fn sign_in_proof(session: &SessionRecord) -> Proof {
        let at = session.authenticated_at.map_or(SystemTime::UNIX_EPOCH, SystemTime::from);
        Proof::RecentSignIn { at, human: true }
    }

    pub async fn session_valid(&self, token: &str) -> ApiResult<bool> {
        self.session_is_live(&sha256_hex(token.as_bytes())).await
    }

    /// The name of the passkey that opened the session. Says nothing about whether the session
    /// is still valid.
    pub fn session_passkey(&self, token: &str) -> Option<String> {
        resource::session_passkey(&self.db, &sha256_hex(token.as_bytes()))
    }

    pub async fn end_session(&self, token: &str) -> ApiResult<()> {
        resource::end_session(&self.db, &self.clock, &sha256_hex(token.as_bytes())).await
    }

    /// Opens a session without a passkey ceremony; for tests and tooling, never routed.
    #[doc(hidden)]
    pub async fn open_session(&self, hours: u32) -> ApiResult<String> {
        let (token, record) = self.new_session(hours, None);
        resource::add_session(&self.db, &self.clock, &record).await?;
        Ok(token)
    }

    fn new_session(&self, hours: u32, passkey_id: Option<Uuid>) -> (String, SessionRecord) {
        let token = random_token();
        let record = SessionRecord {
            token_hash: sha256_hex(token.as_bytes()),
            expires_at: self.clock.now() + Duration::hours(i64::from(hours)),
            passkey_id,
            authenticated_at: Some(self.clock.now()),
        };
        (token, record)
    }

    /// The ceremony id and the options for the browser.
    pub async fn start_registration(
        &self,
        session: Option<&str>,
        address: Option<IpAddr>,
        name: &str,
        setup_token: Option<&str>,
    ) -> ApiResult<(String, CreationChallengeResponse)> {
        self.throttle(address)?;
        let (proof, binding) = if self.db.read().passkeys.is_empty() {
            let given = setup_token.map(str::trim).filter(|t| !t.is_empty());
            let expected = sha256_hex(self.settings.setup_token.as_bytes());
            if given.is_none_or(|t| sha256_hex(t.as_bytes()) != expected) {
                self.auth.failures.record(address);
                return Err(ApiError::Forbidden("setup token does not match".into()));
            }
            (Proof::Grant { grant: SETUP.into() }, SETUP.to_owned())
        } else {
            let session = self.signed_in(session).await?;
            (Self::sign_in_proof(&session), session.token_hash)
        };
        let name = passkey_name(name)?;
        let account = Account { user: (), name: ADMIN, display_name: &self.settings.rp_name };
        let challenge = self
            .auth
            .kagi
            .start_registration_with(&self.passkeys(None), account, proof, &binding, address, name)
            .await
            .map_err(refused)?;
        Ok((challenge.ceremony, challenge.options))
    }

    /// Setting up the first passkey signs in: only then a session token comes back.
    pub async fn finish_registration(
        &self,
        session: Option<&str>,
        ceremony: Option<&str>,
        address: Option<IpAddr>,
        credential: &RegisterPublicKeyCredential,
    ) -> ApiResult<Option<String>> {
        let ceremony = ceremony.ok_or_else(no_ceremony)?;
        if self.db.read().passkeys.is_empty() {
            return self.finish_setup(address, ceremony, credential).await.map(Some);
        }
        let session = self.signed_in(session).await?;
        self.require_step_up(&session)?;
        let store = self.passkeys(Some(&session));
        let registered = self
            .auth
            .kagi
            .finish_carried_registration(&store, ceremony, &session.token_hash, credential)
            .await
            .inspect_err(|err| self.count_failure(address, err))
            .map_err(refused)?;
        let name = registered.data.unwrap_or_default();
        tracing::warn!(%name, added_by = ?session.passkey_id, "passkey added");
        Ok(None)
    }

    async fn finish_setup(
        &self,
        address: Option<IpAddr>,
        ceremony: &str,
        credential: &RegisterPublicKeyCredential,
    ) -> ApiResult<String> {
        let enrolment = self
            .auth
            .kagi
            .finish_enrolment(&self.passkeys(None), ceremony, SETUP, credential)
            .await
            .inspect_err(|err| self.count_failure(address, err))
            .map_err(refused)?;
        let name = enrolment
            .data
            .ok_or_else(|| ApiError::bad_request("passkey ceremony expired, try again"))?;
        let id = Uuid::new_v4();
        let record = PasskeyRecord {
            id,
            name: name.clone(),
            created_at: self.clock.now(),
            last_used_at: None,
            added_by: None,
            passkey: enrolment.passkey,
        };
        let (token, session) = self.new_session(self.settings.session_hours, Some(id));
        resource::add_first_passkey(&self.db, &self.clock, &record, &session).await?;
        tracing::info!(%name, "first passkey registered");
        Ok(token)
    }

    /// The ceremony id and the options for the browser.
    pub async fn start_login(
        &self,
        address: Option<IpAddr>,
    ) -> ApiResult<(String, RequestChallengeResponse)> {
        self.throttle(address)?;
        if self.db.read().passkeys.is_empty() {
            return Err(ApiError::Conflict("no passkey is registered yet".into()));
        }
        let challenge = self
            .auth
            .kagi
            .start_sign_in(&self.passkeys(None), ADMIN, Some(&()), address)
            .await
            .map_err(refused)?;
        Ok((challenge.ceremony, challenge.options))
    }

    /// A session token.
    pub async fn finish_login(
        &self,
        ceremony: Option<&str>,
        address: Option<IpAddr>,
        credential: &PublicKeyCredential,
    ) -> ApiResult<String> {
        self.throttle(address)?;
        let ceremony = ceremony.ok_or_else(no_ceremony)?;
        let store = self.passkeys(None);
        let signed_in = self
            .auth
            .kagi
            .finish_sign_in(&store, ceremony, credential)
            .await
            .inspect_err(|err| self.count_failure(address, err))
            .map_err(refused)?;
        let id = signed_in.passkey;
        let (token, session) = self.new_session(self.settings.session_hours, Some(id));
        match resource::sign_in(&self.db, &self.clock, id, store.used.get(), &session).await? {
            SignIn::Opened(name) => {
                tracing::info!(passkey = %name, "signed in");
                Ok(token)
            }
            SignIn::Cloned(name) => {
                let err = kagi::Error::Cloned { name: Some(name) };
                self.count_failure(address, &err);
                Err(refused(err))
            }
        }
    }

    /// Needs the same recent sign-in as adding one, then ends the sessions it opened.
    pub async fn delete_passkey(&self, session: Option<&str>, id: Uuid) -> ApiResult<()> {
        let session = self.signed_in(session).await?;
        self.require_step_up(&session)?;
        let removed = self
            .auth
            .kagi
            .remove(&self.passkeys(Some(&session)), &(), &id, PasskeyRole::Only, false)
            .await
            .map_err(refused)?;
        tracing::warn!(passkey = %removed.passkey, by = ?session.passkey_id, "passkey removed");
        Ok(())
    }
}
