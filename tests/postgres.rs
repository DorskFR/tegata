//! Against a real Postgres: `TEGATA_TEST_POSTGRES=user:password@host:port`, a superuser on a
//! throwaway server. Skipped without it, except in CI.

use std::sync::{Arc, Mutex};

use sqlx::postgres::{PgConnectOptions, PgSslMode};
use sqlx::{AssertSqlSafe, ConnectOptions, PgConnection};
use tegata::model::State;
use tegata::openbao::{Auth, OpenBao};
use tegata::store::{Address, PostgresSlot, SaveError, Slot, SlotStore, Status, Store, is_away};

struct Server {
    host: String,
    port: u16,
    admin: (String, String),
}

fn server() -> Option<Server> {
    let Ok(target) = std::env::var("TEGATA_TEST_POSTGRES") else {
        assert!(std::env::var_os("CI").is_none(), "CI has to set TEGATA_TEST_POSTGRES");
        eprintln!("skipped: TEGATA_TEST_POSTGRES is not set");
        return None;
    };
    let (login, address) = target.split_once('@').unwrap();
    let (user, password) = login.split_once(':').unwrap();
    let (host, port) = address.split_once(':').unwrap();
    Some(Server {
        host: host.into(),
        port: port.parse().unwrap(),
        admin: (user.into(), password.into()),
    })
}

struct House {
    server: Server,
    name: String,
    password: Arc<Mutex<String>>,
    asked: Arc<Mutex<u32>>,
    bao: Arc<OpenBao>,
}

impl House {
    /// An own database and login role, and an OpenBao that knows its current password.
    async fn new() -> Option<Self> {
        let server = server()?;
        let _ = rustls::crypto::ring::default_provider().install_default();
        let name = format!("t{}", uuid::Uuid::new_v4().simple());
        let password = Arc::new(Mutex::new("first".to_owned()));
        let asked = Arc::new(Mutex::new(0));
        let state = (name.clone(), password.clone(), Arc::clone(&asked));
        let answer = move || {
            let (name, password, asked) = state.clone();
            async move {
                *asked.lock().unwrap() += 1;
                let password = password.lock().unwrap().clone();
                axum::Json(serde_json::json!({
                    "data": { "username": name, "password": password }
                }))
            }
        };
        let app = axum::Router::new().route("/v1/creds", axum::routing::get(answer));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });
        let bao = Arc::new(OpenBao::new(&addr, Auth::Token("t".into()), None).unwrap());
        let house = Self { server, name, password, asked, bao };
        let name = &house.name;
        house.sql(&format!("create role {name} login password 'first'")).await;
        house.sql(&format!("create database {name} owner {name}")).await;
        Some(house)
    }

    async fn admin(&self) -> PgConnection {
        PgConnectOptions::new_without_pgpass()
            .host(&self.server.host)
            .port(self.server.port)
            .database("postgres")
            .username(&self.server.admin.0)
            .password(&self.server.admin.1)
            .ssl_mode(PgSslMode::Disable)
            .connect()
            .await
            .unwrap()
    }

    async fn sql(&self, sql: &str) {
        sqlx::query(AssertSqlSafe(sql.to_owned())).execute(&mut self.admin().await).await.unwrap();
    }

    fn slot(&self) -> PostgresSlot {
        PostgresSlot::new(
            self.bao.clone(),
            Address {
                host: self.server.host.clone(),
                port: self.server.port,
                database: self.name.clone(),
                credentials: "creds".into(),
            },
        )
    }

    async fn drop_connections(&self) {
        let name = &self.name;
        self.sql(&format!(
            "select pg_terminate_backend(pid) from pg_stat_activity where datname = '{name}'"
        ))
        .await;
    }

    async fn end(self) {
        let name = &self.name;
        self.sql(&format!("drop database {name} with (force)")).await;
        self.sql(&format!("drop role {name}")).await;
    }
}

fn fixture() -> State {
    serde_json::from_str(include_str!("fixtures/state-0.13.4.json")).unwrap()
}

fn same(a: &State, b: &State) -> bool {
    serde_json::to_value(a).unwrap() == serde_json::to_value(b).unwrap()
}

#[tokio::test]
async fn the_state_comes_back_unchanged_and_only_the_current_guard_writes() {
    let Some(house) = House::new().await else { return };
    let (a, b) = (house.slot(), house.slot());
    let (first, second) = tokio::join!(a.look(), b.look());
    assert!(first.unwrap().is_none() && second.unwrap().is_none(), "both may set it up at once");
    assert_eq!(a.put(&fixture(), 41, Status::Arriving, 0).await.unwrap(), Some(1));
    assert_eq!(b.put(&State::default(), 1, Status::Active, 0).await.unwrap(), None);
    let held = b.look().await.unwrap().unwrap();
    assert_eq!((held.version, held.status, held.guard), (41, Status::Arriving, 1));
    assert!(same(&held.state, &fixture()));
    assert_eq!(b.put(&held.state, 42, Status::Active, 1).await.unwrap(), Some(2));
    assert_eq!(a.put(&held.state, 42, Status::Moved, 1).await.unwrap(), None);
    house.end().await;
}

#[tokio::test]
async fn two_replicas_writing_at_once_lose_nothing() {
    let Some(house) = House::new().await else { return };
    house.slot().put(&State::default(), 1, Status::Active, 0).await.unwrap();
    let mut writers = tokio::task::JoinSet::new();
    for replica in 0..2 {
        let db = tegata::db::Db::open(Arc::new(SlotStore::new(Arc::new(house.slot()), None, None)));
        let db = db.await.unwrap();
        writers.spawn(async move {
            for n in 0..25 {
                db.update(|s| {
                    s.sessions.push(tegata::account::SessionRecord {
                        token_hash: format!("{replica}-{n}"),
                        expires_at: time::OffsetDateTime::now_utc(),
                        passkey_id: None,
                        authenticated_at: None,
                    });
                    Ok::<_, anyhow::Error>(())
                })
                .await
                .unwrap();
            }
        });
    }
    while let Some(done) = writers.join_next().await {
        done.unwrap();
    }
    let held = house.slot().look().await.unwrap().unwrap();
    assert_eq!((held.state.sessions.len(), held.version), (50, 51));
    house.end().await;
}

#[tokio::test]
async fn a_rotated_password_is_fetched_without_a_restart() {
    let Some(house) = House::new().await else { return };
    let slot = house.slot();
    slot.put(&fixture(), 1, Status::Active, 0).await.unwrap();
    slot.look().await.unwrap();
    assert_eq!(*house.asked.lock().unwrap(), 1, "one connection, one look at the password");

    house.sql(&format!("alter role {} password 'second'", house.name)).await;
    slot.look().await.expect("the open connection goes on");
    *house.password.lock().unwrap() = "second".into();
    house.drop_connections().await;
    assert!(is_away(&slot.look().await.unwrap_err()), "a cut connection is silence");
    slot.look().await.expect("and the next one uses the new password");
    assert_eq!(*house.asked.lock().unwrap(), 2);

    *house.password.lock().unwrap() = "wrong".into();
    let err = house.slot().look().await.unwrap_err();
    assert!(!is_away(&err), "a refused login is no silence: {err:#}");
    house.end().await;
}

#[tokio::test]
async fn silence_and_refusal_are_told_apart() {
    let Some(house) = House::new().await else { return };
    let nobody = |port| {
        PostgresSlot::new(
            house.bao.clone(),
            Address {
                host: "127.0.0.1".into(),
                port,
                database: "tegata".into(),
                credentials: "creds".into(),
            },
        )
    };
    assert!(is_away(&nobody(1).look().await.unwrap_err()), "nobody listens");
    let mute = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let started = std::time::Instant::now();
    let err = nobody(mute.local_addr().unwrap().port()).look().await.unwrap_err();
    assert!(is_away(&err) && started.elapsed().as_secs() < 7, "it accepts and says nothing");

    let store = SlotStore::new(Arc::new(house.slot()), None, None);
    let (state, version) = store.load().await.unwrap();
    house.slot().look().await.unwrap();
    house.sql(&format!("alter database {} allow_connections false", house.name)).await;
    house.drop_connections().await;
    assert!(
        matches!(store.save(&state, version).await, Err(SaveError::Other(err)) if is_away(&err))
    );
    house.sql(&format!("alter database {} allow_connections true", house.name)).await;
    house.end().await;
}
