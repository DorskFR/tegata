//! The last known devices, apps and CA certificate, kept outside the state store so that
//! `/authz` goes on when the store is away. Holds no private key, session or install link.

use std::sync::Mutex;

use anyhow::{Context, bail, ensure};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};

use crate::app::App;
use crate::model::State;
use crate::util::sha256_hex;

const FORMAT: u32 = 1;
/// An unchanged copy is written again this often, so that its age says how old the state is.
const REWRITE_AFTER: Duration = Duration::minutes(10);
/// Clocks of two nodes may differ this much.
const CLOCK_SKEW: Duration = Duration::minutes(5);
/// How long the store may be silent before the copy is read as well.
const STORE_SILENT: std::time::Duration = std::time::Duration::from_secs(10);
const REPORT_AFTER: std::time::Duration = std::time::Duration::from_secs(20);

/// Where the copy lies. `revision` makes a write fail when somebody wrote in between.
#[async_trait]
pub trait Shelf: Send + Sync {
    /// `None` while nothing was ever written.
    async fn get(&self) -> anyhow::Result<(Option<String>, String)>;
    /// False when `revision` is no longer the current one.
    async fn put(&self, body: &str, revision: &str) -> anyhow::Result<bool>;
}

#[derive(Default)]
pub struct MemoryShelf {
    inner: Mutex<(Option<String>, u64)>,
}

#[async_trait]
impl Shelf for MemoryShelf {
    async fn get(&self) -> anyhow::Result<(Option<String>, String)> {
        let inner = self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok((inner.0.clone(), inner.1.to_string()))
    }

    async fn put(&self, body: &str, revision: &str) -> anyhow::Result<bool> {
        let mut inner = self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if inner.1.to_string() != revision {
            return Ok(false);
        }
        *inner = (Some(body.to_owned()), inner.1 + 1);
        Ok(true)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StateCopy {
    format: u32,
    /// The store's version of the state.
    pub version: u64,
    /// When the store last confirmed it.
    #[serde(with = "time::serde::rfc3339")]
    pub saved_at: OffsetDateTime,
    pub ca_pem: String,
    pub state: State,
}

/// The checksum finds damage. It is no signature: whoever may write the copy can admit a device.
#[derive(Serialize, Deserialize)]
struct Envelope {
    sha256: String,
    copy: String,
}

impl StateCopy {
    pub fn new(state: &State, version: u64, saved_at: OffsetDateTime, ca_pem: &str) -> Self {
        // Every field by name, so that a new one has to be decided on here.
        let mut state = State {
            devices: state.devices.clone(),
            passkeys: state.passkeys.clone(),
            apps: state.apps.clone(),
            retired: state.retired.clone(),
            default_deny: state.default_deny,
            sessions: Vec::new(),
            enrollments: Vec::new(),
            ceremonies: Vec::new(),
        };
        for device in &mut state.devices {
            device.last_seen = None;
            device.owner.clear();
        }
        for app in &mut state.apps {
            (app.first_seen, app.last_seen) = (None, None);
        }
        for passkey in &mut state.passkeys {
            passkey.last_used_at = None;
        }
        Self { format: FORMAT, version, saved_at, ca_pem: ca_pem.to_owned(), state }
    }

    pub fn seal(&self) -> anyhow::Result<String> {
        let copy = serde_json::to_string(self)?;
        Ok(serde_json::to_string(&Envelope { sha256: sha256_hex(copy.as_bytes()), copy })?)
    }

    pub fn open(body: &str) -> anyhow::Result<Self> {
        let envelope: Envelope = serde_json::from_str(body).context("the copy is not readable")?;
        ensure!(
            sha256_hex(envelope.copy.as_bytes()) == envelope.sha256,
            "the copy is damaged: its checksum does not match"
        );
        let copy: Self =
            serde_json::from_str(&envelope.copy).context("the copy is not readable")?;
        ensure!(copy.format == FORMAT, "the copy has format {}, not {FORMAT}", copy.format);
        ensure!(!copy.state.passkeys.is_empty(), "the copy holds no passkey");
        ensure!(copy.state.default_deny, "the copy is older than default deny");
        crate::trust::ca::subject_of(&copy.ca_pem).context("the CA certificate in the copy")?;
        Ok(copy)
    }

    /// How old the state in it is, or an error when it is too old to decide on.
    pub fn age(
        &self,
        now: OffsetDateTime,
        limit: std::time::Duration,
    ) -> anyhow::Result<std::time::Duration> {
        let age = now - self.saved_at;
        ensure!(age >= -CLOCK_SKEW, "the copy is dated in the future: {}", self.saved_at);
        let age = std::time::Duration::try_from(age).unwrap_or_default();
        ensure!(age <= limit, "the copy is too old: saved at {}", self.saved_at);
        Ok(age)
    }

    fn same_content(&self, other: &Self) -> bool {
        let content = |c: &Self| serde_json::to_string(&(&c.ca_pem, &c.state)).ok();
        content(self) == content(other)
    }
}

/// The copy, when there is a usable one.
pub async fn load(
    shelf: &dyn Shelf,
    now: OffsetDateTime,
    limit: std::time::Duration,
) -> anyhow::Result<(StateCopy, std::time::Duration)> {
    let (Some(body), _) = shelf.get().await? else { bail!("no copy was saved yet") };
    let copy = StateCopy::open(&body)?;
    let age = copy.age(now, limit)?;
    Ok((copy, age))
}

impl App {
    /// Writes the copy when the state in it changed or it is getting old.
    pub async fn save_copy(&self) -> anyhow::Result<()> {
        let Some(shelf) = &self.shelf else { return Ok(()) };
        let Some((state, version, age)) = self.db.confirmed() else { return Ok(()) };
        let copy = StateCopy::new(&state, version, self.clock.now() - age, self.ca.ca_pem());
        let fresh = |saved: &StateCopy| {
            saved.same_content(&copy) && copy.saved_at - saved.saved_at < REWRITE_AFTER
        };
        let mut last = self.last_copy.lock().await;
        if last.as_ref().is_some_and(fresh) {
            return Ok(());
        }
        let (body, revision) = shelf.get().await?;
        if let Some(Ok(saved)) = body.as_deref().map(StateCopy::open) {
            // This replica lost the store long before the copy was written.
            let now = self.clock.now();
            if saved.saved_at <= now + CLOCK_SKEW && saved.saved_at > copy.saved_at + CLOCK_SKEW {
                return Ok(());
            }
            // Another replica is ahead. A copy nobody renews is instead from before the store
            // was put back to an older version.
            if saved.version > version && copy.saved_at - saved.saved_at < REWRITE_AFTER * 2 {
                return Ok(());
            }
            if saved.age(self.clock.now(), std::time::Duration::MAX).is_ok() && fresh(&saved) {
                *last = Some(saved);
                return Ok(());
            }
        }
        if shelf.put(&copy.seal()?, &revision).await? {
            *last = Some(copy);
        }
        Ok(())
    }

    /// While the store is silent, takes over what another replica saved: a revocation made
    /// there still arrives here.
    pub async fn follow_copy(&self) -> anyhow::Result<()> {
        let Some(shelf) = &self.shelf else { return Ok(()) };
        let silent = self.db.state_age();
        if silent < STORE_SILENT {
            return Ok(());
        }
        if silent > REPORT_AFTER {
            tracing::error!(
                admission_age = ?self.db.admission_age(),
                limit = ?self.settings.max_offline,
                "the state store is away: checking certificates against the last known state"
            );
        }
        let (copy, age) = load(shelf.as_ref(), self.clock.now(), self.settings.max_offline).await?;
        let known = StateCopy::new(&self.db.read(), copy.version, copy.saved_at, &copy.ca_pem);
        let differs = !known.same_content(&copy);
        self.db.adopt(copy.state, copy.version, age, differs);
        Ok(())
    }
}
