use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use async_trait::async_trait;
use reqwest::Method;
use sqlx::postgres::{PgConnectOptions, PgSslMode};
use sqlx::{ConnectOptions, Connection, PgConnection, Row};
use tokio::sync::Mutex;

use super::Away;
use super::slot::{Held, Slot, Status};
use crate::model::State;
use crate::openbao::OpenBao;

/// Over well before a caller of the admin API gives up.
const PATIENCE: Duration = Duration::from_secs(5);
const SETUP_LOCK: i64 = 0x7465_6761_7461;

pub struct Address {
    pub host: String,
    pub port: u16,
    pub database: String,
    /// OpenBao path that returns `username` and `password`.
    pub credentials: String,
}

/// State kept as one row. The password comes from OpenBao when a connection needs it, so it can
/// be rotated while tegata runs.
pub struct PostgresSlot {
    bao: Arc<OpenBao>,
    address: Address,
    login: Mutex<Option<(String, String)>>,
    connection: Mutex<Option<PgConnection>>,
}

/// No answer, as opposed to a refusal. Classes: 08 connection, 53 out of resources, 57 shutting
/// down or starting, 58 disk; 25006 is a read-only disk or standby, 55P03 a lock wait.
fn is_silence(err: &sqlx::Error) -> bool {
    match err {
        sqlx::Error::Io(_) | sqlx::Error::Protocol(_) | sqlx::Error::WorkerCrashed => true,
        sqlx::Error::Database(err) => err.code().is_some_and(|code| {
            ["08", "53", "57", "58"].iter().any(|class| code.starts_with(class))
                || code == "25006"
                || code == "55P03"
        }),
        _ => false,
    }
}

fn explain(err: sqlx::Error) -> anyhow::Error {
    if is_silence(&err) {
        anyhow::Error::from(Away).context(err.to_string())
    } else {
        anyhow::Error::from(err).context("Postgres refused")
    }
}

fn password_rejected(err: &sqlx::Error) -> bool {
    err.as_database_error().and_then(sqlx::error::DatabaseError::code).is_some_and(|c| c == "28P01")
}

impl PostgresSlot {
    pub fn new(bao: Arc<OpenBao>, address: Address) -> Self {
        Self { bao, address, login: Mutex::new(None), connection: Mutex::new(None) }
    }

    async fn login(&self, again: bool) -> anyhow::Result<(String, String)> {
        let mut login = self.login.lock().await;
        if !again && let Some(known) = &*login {
            return Ok(known.clone());
        }
        let body = self.bao.request(Method::GET, &self.address.credentials, None).await?;
        let field = |name: &str| {
            body["data"][name].as_str().map(str::to_owned).with_context(|| format!("no {name}"))
        };
        let fresh = (field("username")?, field("password")?);
        *login = Some(fresh.clone());
        Ok(fresh)
    }

    async fn dial(&self, (user, password): &(String, String)) -> Result<PgConnection, sqlx::Error> {
        PgConnectOptions::new_without_pgpass()
            .host(&self.address.host)
            .port(self.address.port)
            .database(&self.address.database)
            .username(user)
            .password(password)
            .ssl_mode(PgSslMode::Disable)
            .application_name("tegata")
            .options([("statement_timeout", "4000"), ("lock_timeout", "2000")])
            .connect()
            .await
    }

    async fn connect(&self) -> anyhow::Result<PgConnection> {
        let mut connection = match self.dial(&self.login(false).await?).await {
            Err(err) if password_rejected(&err) => {
                self.dial(&self.login(true).await?).await.map_err(explain)?
            }
            other => other.map_err(explain)?,
        };
        let mut setup = connection.begin().await.map_err(explain)?;
        sqlx::query("select pg_advisory_xact_lock($1)")
            .bind(SETUP_LOCK)
            .execute(&mut *setup)
            .await
            .map_err(explain)?;
        sqlx::query(
            "create table if not exists state (
                 only_row boolean primary key default true check (only_row),
                 version bigint not null,
                 status text not null check (status in ('active', 'arriving', 'moved')),
                 guard bigint not null,
                 changed_at timestamptz not null default now(),
                 doc json not null
             )",
        )
        .execute(&mut *setup)
        .await
        .map_err(explain)?;
        setup.commit().await.map_err(explain)?;
        Ok(connection)
    }

    /// Runs `work` on the open connection. One that failed in any way is not used again.
    async fn with<T>(
        &self,
        work: impl AsyncFnOnce(&mut PgConnection) -> Result<T, sqlx::Error>,
    ) -> anyhow::Result<T> {
        let mut held = self.connection.lock().await;
        let done = tokio::time::timeout(PATIENCE, async {
            let mut connection = match held.take() {
                Some(open) => open,
                None => self.connect().await?,
            };
            let out = work(&mut connection).await.map_err(explain)?;
            anyhow::Ok((connection, out))
        });
        let (connection, out) = done
            .await
            .map_err(|_| anyhow::Error::from(Away).context("Postgres did not answer in time"))??;
        *held = Some(connection);
        Ok(out)
    }
}

#[async_trait]
impl Slot for PostgresSlot {
    fn name(&self) -> &'static str {
        "Postgres"
    }

    async fn look(&self) -> anyhow::Result<Option<Held>> {
        let row = self
            .with(async |c| {
                sqlx::query("select version, status, guard, doc::text as doc from state")
                    .fetch_optional(c)
                    .await?
                    .map(|row| {
                        Ok::<_, sqlx::Error>((
                            row.try_get::<i64, _>("version")?,
                            row.try_get::<String, _>("status")?,
                            row.try_get::<i64, _>("guard")?,
                            row.try_get::<String, _>("doc")?,
                        ))
                    })
                    .transpose()
            })
            .await?;
        let Some((version, status, guard, doc)) = row else { return Ok(None) };
        let status = match status.as_str() {
            "active" => Status::Active,
            "arriving" => Status::Arriving,
            _ => Status::Moved,
        };
        Ok(Some(Held {
            state: serde_json::from_str(&doc).context("parsing stored state")?,
            version: version.try_into()?,
            status,
            guard: guard.try_into()?,
        }))
    }

    async fn put(
        &self,
        state: &State,
        version: u64,
        status: Status,
        guard: u64,
    ) -> anyhow::Result<Option<u64>> {
        let doc = serde_json::to_string(state).context("serializing state")?;
        let status = match status {
            Status::Active => "active",
            Status::Arriving => "arriving",
            Status::Moved => "moved",
        };
        let (version, old) = (i64::try_from(version)?, i64::try_from(guard)?);
        let written = self
            .with(async |c| {
                let query = if old == 0 {
                    "insert into state (version, status, guard, doc) values ($1, $2, $3 + 1, $4::json)
                     on conflict do nothing"
                } else {
                    "update state set version = $1, status = $2, guard = $3 + 1, doc = $4::json,
                     changed_at = now() where guard = $3"
                };
                let done = sqlx::query(query)
                    .bind(version)
                    .bind(status)
                    .bind(old)
                    .bind(doc)
                    .execute(c)
                    .await?;
                Ok(done.rows_affected())
            })
            .await?;
        Ok((written == 1).then_some(guard + 1))
    }
}
