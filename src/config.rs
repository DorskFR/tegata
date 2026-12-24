use std::io::IsTerminal;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, bail};
use clap::{Parser, ValueEnum};
use url::Url;

use crate::access::Identities;
use crate::account::Auth;
use crate::app::{App, Settings};
use crate::backup::{self, Shelf, StateCopy};
use crate::clock::{self, SharedClock};
use crate::db::Db;
use crate::openbao::{self, OpenBao};
use crate::store::{
    Address, Away, FileStore, MemoryStore, OpenBaoSlot, PostgresSlot, Slot, SlotStore, Store,
    is_away,
};
use crate::trust::ca::{Ca, LocalCa, OpenBaoCa};
use crate::trust::{ConfigMapWriter, SecretShelf};
use crate::util::{random_token, write_atomic};

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum Backend {
    /// Everything on local disk under `--data-dir`.
    Local,
    /// OpenBao PKI for certificates and KV v2 for state.
    Openbao,
    /// Local CA, state kept in memory only. For trying things out.
    Memory,
}

/// Where the `openbao` backend keeps its state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum StateStore {
    Openbao,
    Postgres,
}

#[derive(Debug, Parser)]
#[command(version, about)]
pub struct Cli {
    #[arg(long, env = "TEGATA_LISTEN", default_value = "0.0.0.0:8080")]
    pub listen: SocketAddr,
    /// Where Envoy's ext_authz reaches `/authz`. Keep it off the public route.
    #[arg(long, env = "TEGATA_AUTHZ_LISTEN", default_value = "0.0.0.0:8081")]
    pub authz_listen: SocketAddr,
    /// The URL browsers use, e.g. https://tegata.example.com. Passkeys are bound to its host.
    #[arg(long, env = "TEGATA_PUBLIC_URL")]
    pub public_url: Url,
    #[arg(long, env = "TEGATA_RP_NAME", default_value = "tegata")]
    pub rp_name: String,
    #[arg(long, env = "TEGATA_BACKEND", value_enum, default_value = "local")]
    pub backend: Backend,
    #[arg(long, env = "TEGATA_DATA_DIR", default_value = "data")]
    pub data_dir: PathBuf,
    #[arg(long, env = "TEGATA_CA_NAME", default_value = "tegata device CA")]
    pub ca_name: String,
    /// Needed to register the first passkey. When unset, a random one is written to
    /// `setup-token` in the data dir.
    #[arg(long, env = "TEGATA_SETUP_TOKEN", hide_env_values = true)]
    pub setup_token: Option<String>,

    #[arg(long, env = "TEGATA_OPENBAO_ADDR")]
    pub openbao_addr: Option<String>,
    #[arg(long, env = "TEGATA_OPENBAO_TOKEN", hide_env_values = true)]
    pub openbao_token: Option<String>,
    #[arg(long, env = "TEGATA_OPENBAO_K8S_MOUNT", default_value = "kubernetes")]
    pub openbao_k8s_mount: String,
    #[arg(long, env = "TEGATA_OPENBAO_K8S_ROLE")]
    pub openbao_k8s_role: Option<String>,
    #[arg(long, env = "TEGATA_OPENBAO_CA_CERT")]
    pub openbao_ca_cert: Option<PathBuf>,
    /// Refuse a plain http:// OpenBao address that is not loopback, instead of warning.
    #[arg(long, env = "TEGATA_OPENBAO_REQUIRE_TLS", default_value_t = false)]
    pub openbao_require_tls: bool,
    #[arg(long, env = "TEGATA_OPENBAO_PKI_MOUNT", default_value = "pki")]
    pub openbao_pki_mount: String,
    #[arg(long, env = "TEGATA_OPENBAO_PKI_ROLE", default_value = "device")]
    pub openbao_pki_role: String,
    #[arg(long, env = "TEGATA_OPENBAO_KV_MOUNT", default_value = "secret")]
    pub openbao_kv_mount: String,
    #[arg(long, env = "TEGATA_OPENBAO_KV_PATH", default_value = "tegata/state")]
    pub openbao_kv_path: String,

    /// Where the `openbao` backend keeps the state. With `--postgres-host` set, a replica
    /// started with the other value than before moves the state there first.
    #[arg(long, env = "TEGATA_STATE_STORE", value_enum, default_value = "openbao")]
    pub state_store: StateStore,
    #[arg(long, env = "TEGATA_POSTGRES_HOST")]
    pub postgres_host: Option<String>,
    #[arg(long, env = "TEGATA_POSTGRES_PORT", default_value_t = 5432)]
    pub postgres_port: u16,
    #[arg(long, env = "TEGATA_POSTGRES_DATABASE", default_value = "tegata")]
    pub postgres_database: String,
    /// OpenBao path that returns `username` and `password`, read whenever a connection needs
    /// them, e.g. `database/static-creds/tegata`.
    #[arg(long, env = "TEGATA_POSTGRES_CREDENTIALS")]
    pub postgres_credentials: Option<String>,

    /// Emergency, when the Postgres database is lost: takes the state from the saved copy into
    /// OpenBao, however old the copy is. Sessions and install links are gone.
    #[arg(long, env = "TEGATA_STATE_FROM_COPY", default_value_t = false)]
    pub state_from_copy: bool,

    #[arg(long, env = "TEGATA_DEFAULT_VALIDITY_DAYS", default_value_t = 365)]
    pub default_validity_days: u32,
    /// Longest validity offered. Defaults to whatever the CA itself has left.
    #[arg(long, env = "TEGATA_MAX_VALIDITY_DAYS")]
    pub max_validity_days: Option<u32>,
    #[arg(long, env = "TEGATA_EXPIRING_DAYS", default_value_t = 14)]
    pub expiring_days: u32,
    /// Flag devices in use but not seen for this many days; 0 turns it off.
    #[arg(long, env = "TEGATA_STALE_DAYS", default_value_t = 30)]
    pub stale_days: u32,
    #[arg(long, env = "TEGATA_ENROLLMENT_MINUTES", default_value_t = 30)]
    pub enrollment_minutes: u32,
    #[arg(long, env = "TEGATA_SESSION_HOURS", default_value_t = 12)]
    pub session_hours: u32,
    /// Let `/authz` accept certificates tegata did not issue, e.g. while migrating.
    #[arg(long, env = "TEGATA_AUTHZ_ALLOW_UNKNOWN", default_value_t = false)]
    pub authz_allow_unknown: bool,
    /// JSON file of service identities: certificates tegata did not issue, authorised like
    /// devices. Re-read when it changes.
    #[arg(long, env = "TEGATA_SERVICE_IDENTITIES")]
    pub service_identities: Option<PathBuf>,

    /// `namespace/name` of a ConfigMap to keep filled with `ca.crt` and `ca.crl`.
    #[arg(long, env = "TEGATA_TRUST_CONFIGMAP")]
    pub trust_configmap: Option<String>,
    /// More CA certificates (PEM files) to publish alongside tegata's own.
    #[arg(long, env = "TEGATA_EXTRA_CA_FILES", value_delimiter = ',')]
    pub extra_ca_files: Vec<PathBuf>,
    /// More CRLs (PEM files) to publish, one per extra CA.
    #[arg(long, env = "TEGATA_EXTRA_CRL_FILES", value_delimiter = ',')]
    pub extra_crl_files: Vec<PathBuf>,
    #[arg(long, env = "TEGATA_CRL_REFRESH_MINUTES", default_value_t = 60)]
    pub crl_refresh_minutes: u64,
    /// The admin API answers 503 when the state could not be reloaded for this long, and so
    /// do `/authz` and readiness unless `--state-copy-secret` is set.
    #[arg(long, env = "TEGATA_MAX_STATE_AGE_SECONDS", default_value_t = 30)]
    pub max_state_age_seconds: u64,
    /// `namespace/name` of an existing Secret for a copy of devices, apps and the CA
    /// certificate, so that `/authz` goes on while the state cannot be reached.
    #[arg(long, env = "TEGATA_STATE_COPY_SECRET")]
    pub state_copy_secret: Option<String>,
    /// With `--state-copy-secret`: `/authz` refuses once the last known state is this old.
    #[arg(long, env = "TEGATA_MAX_OFFLINE_HOURS", default_value_t = 24)]
    pub max_offline_hours: u64,
    /// Proxies in front of the gateway that append to `X-Forwarded-For`; the client IP is
    /// the entry this many places from the end.
    #[arg(long, env = "TEGATA_TRUSTED_HOPS", default_value_t = 0)]
    pub trusted_hops: usize,
    /// hmm server that receives UI feedback reports. Unset or empty hides the feedback panel.
    #[arg(long, env = "TEGATA_FEEDBACK_URL", default_value = "")]
    pub feedback_url: String,
}

const WAIT_FOR_OPENBAO: std::time::Duration = std::time::Duration::from_secs(60);
/// Short, because a copy can take over and every site waits for this pod.
const WAIT_WITH_COPY: std::time::Duration = std::time::Duration::from_secs(15);
/// For the store once OpenBao was found to be away: the liveness probe is waiting too.
const WAIT_AGAIN: std::time::Duration = std::time::Duration::from_secs(5);

/// What a replica starts on when the store or OpenBao is away.
struct Fallback<'a> {
    shelf: Option<&'a dyn Shelf>,
    clock: &'a dyn clock::Clock,
    limit: std::time::Duration,
}

impl Fallback<'_> {
    async fn copy(&self) -> anyhow::Result<(StateCopy, std::time::Duration)> {
        let place = self.shelf.context("no copy is kept")?;
        backup::load(place, self.clock.now(), self.limit).await
    }

    /// The CA certificate, and whether it comes from the copy.
    async fn ca_pem(&self, bao: &OpenBao, mount: &str) -> anyhow::Result<(String, bool)> {
        let patience = if self.shelf.is_some() { WAIT_WITH_COPY } else { WAIT_FOR_OPENBAO };
        let copy = match OpenBaoCa::fetch_ca(bao, mount, patience).await {
            Ok(pem) => return Ok((pem, false)),
            Err(err) if is_away(&err) => self.copy().await,
            Err(err) => Err(err),
        };
        match copy {
            Ok((copy, _)) => {
                tracing::error!("OpenBao is away: the CA certificate comes from the saved copy");
                Ok((copy.ca_pem, true))
            }
            Err(err) => {
                tracing::warn!(error = ?err, "no CA certificate yet");
                Ok((OpenBaoCa::fetch_ca(bao, mount, WAIT_FOR_OPENBAO).await?, false))
            }
        }
    }

    async fn open(&self, store: Arc<dyn Store>, wait: std::time::Duration) -> anyhow::Result<Db> {
        if self.shelf.is_none() {
            return Db::open(store).await;
        }
        let opened = tokio::time::timeout(wait, Db::open(store.clone())).await;
        let err = match opened.unwrap_or_else(|_| Err(Away.into())) {
            Err(err) if is_away(&err) => err,
            Err(err) => return Err(err),
            Ok(db) => {
                let known = db.confirmed().map(|(_, version, _)| version);
                if let Ok((copy, _)) = self.copy().await
                    && known.is_some_and(|known| known < copy.version)
                {
                    tracing::error!(
                        ?known,
                        copy = copy.version,
                        "accepted an older state than the saved copy holds, as after a restore: \
                         check it for revocations and groups that are missing"
                    );
                }
                return Ok(db);
            }
        };
        let (copy, age) = self.copy().await.with_context(|| format!("{err:#}"))?;
        tracing::error!(error = ?err, ?age, "the state store is away: starting on the saved copy");
        Ok(Db::from_copy(store, copy.state, copy.version, age))
    }
}

/// Whether `addr` is http:// to anything but a loopback host.
fn plaintext_remote(addr: &str) -> anyhow::Result<bool> {
    let url =
        Url::parse(addr).with_context(|| format!("TEGATA_OPENBAO_ADDR {addr} is not a URL"))?;
    if url.scheme() != "http" {
        return Ok(false);
    }
    let loopback = match url.host() {
        Some(url::Host::Domain(name)) => name.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    };
    Ok(!loopback)
}

impl Cli {
    /// Writes a generated setup token where only this user can read it, never to the logs.
    async fn hand_out_setup_token(&self, token: &str) {
        let path = self.data_dir.join("setup-token");
        let written = async {
            tokio::fs::create_dir_all(&self.data_dir).await?;
            write_atomic(&path, format!("{token}\n").as_bytes(), 0o600).await
        };
        match written.await {
            Ok(()) => {
                tracing::warn!(path = %path.display(), "no passkey registered yet: open the app and use the setup token in this file");
            }
            Err(err) => {
                tracing::warn!(path = %path.display(), %err, "no passkey registered yet, and the setup token could not be written: set TEGATA_SETUP_TOKEN");
            }
        }
        if std::io::stderr().is_terminal() {
            eprintln!("setup token: {token}");
        }
    }

    fn openbao(&self) -> anyhow::Result<Arc<OpenBao>> {
        let addr = self.openbao_addr.as_deref().context("TEGATA_OPENBAO_ADDR is required")?;
        if plaintext_remote(addr)? {
            if self.openbao_require_tls {
                bail!(
                    "TEGATA_OPENBAO_ADDR {addr} is plain http; use https (TEGATA_OPENBAO_CA_CERT \
                     for a private CA) or unset TEGATA_OPENBAO_REQUIRE_TLS"
                );
            }
            tracing::warn!(
                %addr,
                "OpenBao is reached over plain http: device private keys, the OpenBao token and \
                 the published CA and CRL cross the network unencrypted and unauthenticated; \
                 use https, and set TEGATA_OPENBAO_REQUIRE_TLS=true to refuse this"
            );
        }
        let auth = match (&self.openbao_token, &self.openbao_k8s_role) {
            (Some(token), _) => openbao::Auth::Token(token.clone()),
            (None, Some(role)) => OpenBao::kubernetes(self.openbao_k8s_mount.clone(), role.clone()),
            (None, None) => bail!("set TEGATA_OPENBAO_TOKEN or TEGATA_OPENBAO_K8S_ROLE"),
        };
        let ca = self.openbao_ca_cert.as_ref().map(std::fs::read).transpose()?;
        Ok(Arc::new(OpenBao::new(addr, auth, ca.as_deref())?))
    }

    fn state_in(
        &self,
        bao: &Arc<OpenBao>,
        place: Option<&Arc<dyn Shelf>>,
    ) -> anyhow::Result<Arc<dyn Store>> {
        let openbao: Arc<dyn Slot> = Arc::new(OpenBaoSlot::new(
            bao.clone(),
            self.openbao_kv_mount.clone(),
            self.openbao_kv_path.clone(),
        ));
        let Some(host) = self.postgres_host.clone() else {
            if self.state_store == StateStore::Postgres {
                bail!("TEGATA_STATE_STORE=postgres needs TEGATA_POSTGRES_HOST");
            }
            if self.state_from_copy {
                let place =
                    place.context("TEGATA_STATE_FROM_COPY needs TEGATA_STATE_COPY_SECRET")?;
                return Ok(Arc::new(SlotStore::from_copy(openbao, place.clone())));
            }
            return Ok(Arc::new(SlotStore::new(openbao, None, place.cloned())));
        };
        if self.state_from_copy {
            bail!("TEGATA_STATE_FROM_COPY gives up the database: unset TEGATA_POSTGRES_HOST");
        }
        let address = Address {
            host,
            port: self.postgres_port,
            database: self.postgres_database.clone(),
            credentials: self
                .postgres_credentials
                .clone()
                .context("TEGATA_POSTGRES_HOST needs TEGATA_POSTGRES_CREDENTIALS")?,
        };
        let postgres: Arc<dyn Slot> = Arc::new(PostgresSlot::new(bao.clone(), address));
        Ok(Arc::new(match self.state_store {
            StateStore::Openbao => SlotStore::new(openbao, Some(postgres), place.cloned()),
            StateStore::Postgres => SlotStore::new(postgres, Some(openbao), place.cloned()),
        }))
    }

    fn trust_writer(&self) -> anyhow::Result<Option<ConfigMapWriter>> {
        self.trust_configmap
            .as_deref()
            .map(|target| {
                let (ns, name) = target
                    .split_once('/')
                    .context("TEGATA_TRUST_CONFIGMAP must be namespace/name")?;
                ConfigMapWriter::in_cluster(ns.to_owned(), name.to_owned())
            })
            .transpose()
    }

    /// The default, the longest and the offered validity in days, for a CA valid for `left`.
    fn validity(&self, left: time::Duration) -> anyhow::Result<(u32, u32, Vec<u32>)> {
        let ca_days = u32::try_from(left.whole_days()).unwrap_or(0);
        if ca_days == 0 {
            bail!("the CA expires within a day; renew it before issuing certificates");
        }
        let max_validity_days = self.max_validity_days.map_or(ca_days, |m| m.clamp(1, ca_days));
        let default_validity_days = self.default_validity_days.clamp(1, max_validity_days);
        let mut presets: Vec<u32> =
            [30, 90, 365, 730, 1825].into_iter().filter(|d| *d < max_validity_days).collect();
        presets.push(max_validity_days);
        if !presets.contains(&default_validity_days) {
            presets.push(default_validity_days);
            presets.sort_unstable();
        }
        Ok((default_validity_days, max_validity_days, presets))
    }

    pub async fn build(self) -> anyhow::Result<App> {
        let place = self
            .state_copy_secret
            .as_deref()
            .map(|target| {
                let (ns, name) = target
                    .split_once('/')
                    .context("TEGATA_STATE_COPY_SECRET must be namespace/name")?;
                anyhow::Ok(Arc::new(SecretShelf::in_cluster(ns, name)?) as Arc<dyn Shelf>)
            })
            .transpose()?;
        self.build_on(None, place, clock::system()).await
    }

    pub async fn build_with_store(self, shared: Option<Arc<dyn Store>>) -> anyhow::Result<App> {
        self.build_with(shared, clock::system()).await
    }

    /// `shared` replaces the backend's own state store; replicas in tests share one.
    pub async fn build_with(
        self,
        shared: Option<Arc<dyn Store>>,
        clock: SharedClock,
    ) -> anyhow::Result<App> {
        self.build_on(shared, None, clock).await
    }

    pub async fn build_on(
        self,
        shared: Option<Arc<dyn Store>>,
        place: Option<Arc<dyn Shelf>>,
        clock: SharedClock,
    ) -> anyhow::Result<App> {
        if place.is_some() && matches!(self.backend, Backend::Local) {
            bail!(
                "a copy of the state needs a store with versions, which the local backend is not"
            );
        }
        let max_state_age = std::time::Duration::from_secs(self.max_state_age_seconds.max(1));
        let fallback = Fallback {
            shelf: place.as_deref(),
            clock: clock.as_ref(),
            limit: std::time::Duration::from_secs(
                self.max_offline_hours.max(1).saturating_mul(3600),
            ),
        };
        let max_offline = if place.is_some() { fallback.limit } else { max_state_age };
        let mut store_wait = WAIT_WITH_COPY;
        let (store, ca): (Arc<dyn Store>, Arc<dyn Ca>) = match self.backend {
            Backend::Local => (
                Arc::new(FileStore::new(self.data_dir.join("state.json"))),
                Arc::new(
                    LocalCa::open(self.data_dir.join("ca"), &self.ca_name, clock.clone()).await?,
                ),
            ),
            Backend::Memory => (
                Arc::new(MemoryStore::default()),
                Arc::new(
                    LocalCa::open(self.data_dir.join("ca"), &self.ca_name, clock.clone()).await?,
                ),
            ),
            Backend::Openbao => {
                let bao = self.openbao()?;
                let (ca_pem, from_copy) = fallback.ca_pem(&bao, &self.openbao_pki_mount).await?;
                if from_copy {
                    store_wait = WAIT_AGAIN;
                }
                (
                    self.state_in(&bao, place.as_ref())?,
                    Arc::new(OpenBaoCa::new(
                        bao,
                        self.openbao_pki_mount.clone(),
                        self.openbao_pki_role.clone(),
                        ca_pem,
                    )?),
                )
            }
        };
        let store = shared.unwrap_or(store);
        let trust = self.trust_writer()?;
        let read_all = |files: &[PathBuf]| -> anyhow::Result<Vec<String>> {
            files
                .iter()
                .map(|f| {
                    std::fs::read_to_string(f).with_context(|| format!("reading {}", f.display()))
                })
                .collect()
        };
        let configured_token = match self.setup_token.as_deref().map(str::trim) {
            Some("") => bail!("TEGATA_SETUP_TOKEN is set but empty; unset it or give it a value"),
            other => other.map(str::to_owned),
        };
        let setup_token = configured_token.clone().unwrap_or_else(random_token);
        let (default_validity_days, max_validity_days, presets) =
            self.validity(ca.not_after() - clock.now())?;
        let settings = Settings {
            public_url: self.public_url.clone(),
            rp_name: self.rp_name.clone(),
            default_validity_days,
            max_validity_days,
            validity_presets: presets,
            expiring_days: self.expiring_days,
            stale_days: self.stale_days,
            enrollment_minutes: self.enrollment_minutes,
            session_hours: self.session_hours,
            authz_allow_unknown: self.authz_allow_unknown,
            extra_ca_pem: read_all(&self.extra_ca_files)?,
            extra_crl_pem: read_all(&self.extra_crl_files)?,
            setup_token,
            max_state_age,
            max_offline,
            trusted_hops: self.trusted_hops,
            feedback_url: match self.feedback_url.trim() {
                "" => None,
                raw => Some(Url::parse(raw).context("TEGATA_FEEDBACK_URL")?),
            },
        };
        let identities = Identities::open(self.service_identities.clone())?;
        let db = Arc::new(fallback.open(store, store_wait).await?);
        let auth = Auth::new(&settings.public_url, &settings.rp_name, db.clone(), clock.clone())?;
        if db.read().passkeys.is_empty() && configured_token.is_none() {
            self.hand_out_setup_token(&settings.setup_token).await;
        }
        App::new(settings, db, ca, auth, trust, identities, clock)
            .with_shelf(place)
            .with_default_deny()
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_http_is_flagged_unless_loopback() {
        for addr in ["http://openbao.security.svc.cluster.local:8200", "http://10.0.0.5:8200"] {
            assert!(plaintext_remote(addr).unwrap(), "{addr}");
        }
        for addr in [
            "https://openbao.security.svc.cluster.local:8200",
            "http://127.0.0.1:8200",
            "http://localhost:8200",
            "http://[::1]:8200",
        ] {
            assert!(!plaintext_remote(addr).unwrap(), "{addr}");
        }
        assert!(plaintext_remote("not a url").is_err());
    }

    #[tokio::test]
    async fn require_tls_refuses_plain_http() {
        let cli = Cli::parse_from([
            "tegata",
            "--public-url",
            "https://tegata.test",
            "--backend",
            "openbao",
            "--openbao-addr",
            "http://openbao.example:8200",
            "--openbao-token",
            "t",
            "--openbao-require-tls",
        ]);
        let err = cli.build().await.err().expect("refused");
        assert!(err.to_string().contains("plain http"), "{err}");
    }
}
