use std::sync::{Arc, RwLock};

use anyhow::anyhow;
use tokio::sync::Mutex;
use tokio::time::{Duration, Instant};

use crate::model::State;
use crate::store::{SaveError, Store};

/// Lower bound between two store loads triggered by cache misses.
pub const MISS_RELOAD_INTERVAL: Duration = Duration::from_secs(1);

/// Enough to get through while another replica keeps writing, and still over within seconds.
const WRITE_ATTEMPTS: u64 = 20;

#[derive(Clone)]
struct Snapshot {
    state: Arc<State>,
    version: Option<u64>,
    /// Taken from the copy, which lacks sessions and install links: never written back.
    from_copy: bool,
}

/// A store that went back in time, as after a restore, may lack revocations.
fn refuse_older(loaded: Option<u64>, known: Option<u64>) -> anyhow::Result<()> {
    let (Some(loaded), Some(known)) = (loaded, known) else { return Ok(()) };
    if loaded < known {
        tracing::error!(
            loaded,
            known,
            "the store holds an older state than this replica knows, as after a restore: check it \
             for revocations and groups that are missing, then restart tegata to accept it"
        );
        return Err(anyhow!("the store went back from version {known} to {loaded}"));
    }
    Ok(())
}

/// Cached state with serialized, compare-and-set writes. Readers get the last committed
/// snapshot and never wait on the store.
pub struct Db {
    store: Arc<dyn Store>,
    snapshot: RwLock<Snapshot>,
    /// Held across every store load and save, so a load never lands over a newer write.
    writer: Mutex<()>,
    /// When the last completed load started.
    loaded_at: Mutex<Instant>,
    /// When a load or save last succeeded; `None` when the store never answered.
    confirmed_at: std::sync::Mutex<Option<Instant>>,
    /// When the copy was last read, and how old the state in it was then.
    copy_read: std::sync::Mutex<Option<(Instant, Duration)>>,
}

fn lock<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Db {
    pub async fn open(store: Arc<dyn Store>) -> anyhow::Result<Self> {
        let started = Instant::now();
        let (state, version) = store.load().await?;
        Ok(Self {
            store,
            snapshot: RwLock::new(Snapshot { state: Arc::new(state), version, from_copy: false }),
            writer: Mutex::new(()),
            loaded_at: Mutex::new(started),
            confirmed_at: std::sync::Mutex::new(Some(started)),
            copy_read: std::sync::Mutex::new(None),
        })
    }

    /// Starts on a copy whose state was confirmed `age` ago, while the store does not answer.
    pub fn from_copy(store: Arc<dyn Store>, state: State, version: u64, age: Duration) -> Self {
        let now = Instant::now();
        Self {
            store,
            snapshot: RwLock::new(Snapshot {
                state: Arc::new(state),
                version: Some(version),
                from_copy: true,
            }),
            writer: Mutex::new(()),
            loaded_at: Mutex::new(now),
            confirmed_at: std::sync::Mutex::new(None),
            copy_read: std::sync::Mutex::new(Some((now, age))),
        }
    }

    /// Takes over a copy unless it is older than what is known here. Sessions and links, which
    /// it lacks, stay as they were known.
    pub fn adopt(&self, mut state: State, version: u64, age: Duration, differs: bool) {
        let mut current = self.snapshot.write().unwrap_or_else(std::sync::PoisonError::into_inner);
        match current.version {
            Some(known) if version == known && !differs => {}
            Some(known) if version >= known => {
                if differs {
                    tracing::warn!(known, version, "took over a changed state from the saved copy");
                }
                state.sessions.clone_from(&current.state.sessions);
                state.enrollments.clone_from(&current.state.enrollments);
                *current =
                    Snapshot { state: Arc::new(state), version: Some(version), from_copy: true };
            }
            _ => return,
        }
        *lock(&self.copy_read) = Some((Instant::now(), age));
    }

    /// How long since the store last answered a load or save.
    pub fn state_age(&self) -> Duration {
        lock(&self.confirmed_at).map_or(Duration::MAX, |at| at.elapsed())
    }

    /// How old the state is at most, whether the store or the copy confirmed it.
    pub fn admission_age(&self) -> Duration {
        let copy = *lock(&self.copy_read);
        let copy = copy.map_or(Duration::MAX, |(at, age)| age.saturating_add(at.elapsed()));
        self.state_age().min(copy)
    }

    /// The state, its version and age, when it came from the store.
    pub fn confirmed(&self) -> Option<(Arc<State>, u64, Duration)> {
        let age = (*lock(&self.confirmed_at))?.elapsed();
        let current = self.current();
        if current.from_copy {
            return None;
        }
        Some((current.state, current.version?, age))
    }

    fn confirm(&self, at: Instant) {
        let mut confirmed = lock(&self.confirmed_at);
        *confirmed = (*confirmed).max(Some(at));
    }

    pub fn read(&self) -> Arc<State> {
        self.current().state
    }

    fn current(&self) -> Snapshot {
        self.snapshot.read().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
    }

    /// Replaces what is known by what the store holds, unless a newer copy arrived meanwhile.
    fn commit(&self, state: Arc<State>, version: Option<u64>) {
        let mut current = self.snapshot.write().unwrap_or_else(std::sync::PoisonError::into_inner);
        if current.from_copy && version < current.version {
            return;
        }
        *current = Snapshot { state, version, from_copy: false };
    }

    /// Picks up writes made by other replicas. Never moves the cache backwards.
    pub async fn refresh(&self) -> anyhow::Result<()> {
        let mut loaded_at = self.loaded_at.lock().await;
        let started = Instant::now();
        self.load_newer().await?;
        *loaded_at = started;
        Ok(())
    }

    /// Like `refresh`, for lookups that missed the cache: returns once a load that started
    /// after the call has finished, but loads at most once per `MISS_RELOAD_INTERVAL`
    /// however many callers miss, since the misses can come from anyone.
    pub async fn refresh_on_miss(&self) -> anyhow::Result<()> {
        let asked = Instant::now();
        let mut loaded_at = self.loaded_at.lock().await;
        if *loaded_at > asked {
            return Ok(());
        }
        tokio::time::sleep_until(*loaded_at + MISS_RELOAD_INTERVAL).await;
        let started = Instant::now();
        self.load_newer().await?;
        *loaded_at = started;
        Ok(())
    }

    async fn load_newer(&self) -> anyhow::Result<()> {
        let _writer = self.writer.lock().await;
        self.load_locked().await
    }

    /// The caller holds `writer`.
    async fn load_locked(&self) -> anyhow::Result<()> {
        let started = Instant::now();
        let (state, version) = self.store.load().await?;
        let current = self.current();
        refuse_older(version, current.version)?;
        let newer = current.from_copy || version.is_none() || version > current.version;
        if newer {
            self.commit(Arc::new(state), version);
        }
        self.confirm(started);
        Ok(())
    }

    /// Applies `f` to a copy of the state and persists it. `f` may run again after a
    /// concurrent write elsewhere, so it must only depend on the state it is given.
    pub async fn update<T, E>(&self, mut f: impl FnMut(&mut State) -> Result<T, E>) -> Result<T, E>
    where
        E: From<anyhow::Error>,
    {
        let _writer = self.writer.lock().await;
        if self.current().from_copy {
            self.load_locked().await?;
        }
        let current = self.current();
        if current.from_copy {
            return Err(anyhow!("the state store is behind the saved copy").into());
        }
        let (mut base, mut version) = (current.state, current.version);
        for attempt in 0..WRITE_ATTEMPTS {
            let mut next = State::clone(&*base);
            let out = f(&mut next)?;
            let started = Instant::now();
            match self.store.save(&next, version).await {
                Ok(saved) => {
                    self.confirm(started);
                    self.commit(Arc::new(next), version.map(|_| saved));
                    return Ok(out);
                }
                Err(SaveError::Conflict) => {
                    let pause = rand::random_range(0..=5 * attempt);
                    tokio::time::sleep(Duration::from_millis(pause)).await;
                    let started = Instant::now();
                    let (state, loaded) = self.store.load().await?;
                    refuse_older(loaded, self.current().version)?;
                    self.confirm(started);
                    (base, version) = (Arc::new(state), loaded);
                    self.commit(base.clone(), version);
                }
                Err(SaveError::Other(err)) => return Err(err.into()),
            }
        }
        Err(anyhow!("state kept changing during update").into())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use async_trait::async_trait;

    use super::*;
    use crate::store::MemoryStore;

    #[derive(Default)]
    struct CountingStore {
        inner: MemoryStore,
        loads: AtomicU32,
    }

    #[async_trait]
    impl Store for CountingStore {
        async fn load(&self) -> anyhow::Result<(State, Option<u64>)> {
            self.loads.fetch_add(1, Ordering::SeqCst);
            self.inner.load().await
        }

        async fn save(&self, state: &State, version: Option<u64>) -> Result<u64, SaveError> {
            self.inner.save(state, version).await
        }
    }

    #[tokio::test(start_paused = true)]
    async fn misses_share_rate_limited_loads_that_still_see_new_writes() {
        let store = Arc::new(CountingStore::default());
        let db = Arc::new(Db::open(store.clone()).await.unwrap());
        let mut state = State::default();
        state.sessions.push(crate::account::SessionRecord {
            token_hash: "x".into(),
            expires_at: time::OffsetDateTime::now_utc(),
            passkey_id: None,
            authenticated_at: None,
        });
        store.save(&state, Some(0)).await.unwrap();

        let misses: Vec<_> = (0..50)
            .map(|_| {
                let db = db.clone();
                tokio::spawn(async move { db.refresh_on_miss().await.unwrap() })
            })
            .collect();
        for miss in misses {
            miss.await.unwrap();
        }
        assert_eq!(store.loads.load(Ordering::SeqCst), 2, "50 misses cost one load");
        assert_eq!(db.read().sessions.len(), 1, "a write made before the miss is seen");

        let before = Instant::now();
        db.refresh_on_miss().await.unwrap();
        assert!(before.elapsed() >= MISS_RELOAD_INTERVAL / 2, "back-to-back misses are spaced");
        assert_eq!(store.loads.load(Ordering::SeqCst), 3);
    }

    /// Versionless like `FileStore`; loads and saves can be held open by the test.
    struct SlowStore {
        inner: MemoryStore,
        load_delay: std::sync::Mutex<Duration>,
        save_gate: tokio::sync::Semaphore,
    }

    impl Default for SlowStore {
        fn default() -> Self {
            Self {
                inner: MemoryStore::default(),
                load_delay: std::sync::Mutex::new(Duration::ZERO),
                save_gate: tokio::sync::Semaphore::new(0),
            }
        }
    }

    #[async_trait]
    impl Store for SlowStore {
        async fn load(&self) -> anyhow::Result<(State, Option<u64>)> {
            let (state, _) = self.inner.load().await?;
            let delay = *self.load_delay.lock().unwrap();
            tokio::time::sleep(delay).await;
            Ok((state, None))
        }

        async fn save(&self, state: &State, _: Option<u64>) -> Result<u64, SaveError> {
            drop(self.save_gate.acquire().await.unwrap());
            let version = self.inner.load().await?.1;
            self.inner.save(state, version).await
        }
    }

    fn session(hash: &str) -> crate::account::SessionRecord {
        crate::account::SessionRecord {
            token_hash: hash.into(),
            expires_at: time::OffsetDateTime::now_utc() + time::Duration::hours(1),
            passkey_id: None,
            authenticated_at: None,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn reads_do_not_wait_for_a_slow_save() {
        let store = Arc::new(SlowStore::default());
        let db = Arc::new(Db::open(store.clone()).await.unwrap());
        let writer = db.clone();
        let write = tokio::spawn(async move {
            writer
                .update(|s| {
                    s.sessions.push(session("a"));
                    Ok::<_, anyhow::Error>(())
                })
                .await
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let read = tokio::time::timeout(Duration::from_millis(100), async { db.read() }).await;
        assert!(read.unwrap().sessions.is_empty(), "the read returns the committed state");
        store.save_gate.add_permits(1);
        write.await.unwrap().unwrap();
        assert_eq!(db.read().sessions.len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_refresh_never_rolls_back_a_write_that_finished_during_its_load() {
        let store = Arc::new(SlowStore::default());
        store.save_gate.add_permits(100);
        let db = Arc::new(Db::open(store.clone()).await.unwrap());
        *store.load_delay.lock().unwrap() = Duration::from_millis(200);
        let refresher = db.clone();
        let refresh = tokio::spawn(async move { refresher.refresh().await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        db.update(|s| {
            s.sessions.push(session("logged-in"));
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
        refresh.await.unwrap().unwrap();
        db.update(|s| {
            s.sessions.push(session("later"));
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
        let hashes: Vec<_> = store
            .inner
            .load()
            .await
            .unwrap()
            .0
            .sessions
            .into_iter()
            .map(|s| s.token_hash)
            .collect();
        assert_eq!(hashes, ["logged-in", "later"]);
    }

    /// Another replica writes just before each of the first `conflicts` saves.
    struct BusyStore {
        inner: MemoryStore,
        conflicts: AtomicU32,
    }

    #[async_trait]
    impl Store for BusyStore {
        async fn load(&self) -> anyhow::Result<(State, Option<u64>)> {
            self.inner.load().await
        }

        async fn save(&self, state: &State, version: Option<u64>) -> Result<u64, SaveError> {
            let left = self.conflicts.load(Ordering::SeqCst);
            if left > 0 {
                self.conflicts.store(left - 1, Ordering::SeqCst);
                let (theirs, current) = self.inner.load().await?;
                self.inner.save(&theirs, current).await?;
            }
            self.inner.save(state, version).await
        }
    }

    #[tokio::test(start_paused = true)]
    async fn update_outlasts_a_busy_replica_but_not_forever() {
        for (conflicts, written) in [(15, true), (u32::MAX, false)] {
            let store = Arc::new(BusyStore {
                inner: MemoryStore::default(),
                conflicts: AtomicU32::new(conflicts),
            });
            let db = Db::open(store.clone()).await.unwrap();
            let started = Instant::now();
            let result = db.update(|s| {
                s.sessions.push(session("mine"));
                Ok::<_, anyhow::Error>(())
            });
            assert_eq!(result.await.is_ok(), written, "{conflicts} conflicts");
            assert!(started.elapsed() < Duration::from_secs(5));
            let stored = store.inner.load().await.unwrap().0.sessions.len();
            assert_eq!(stored, usize::from(written));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn update_persists_and_retries_on_conflict() {
        let store = Arc::new(MemoryStore::default());
        let db = Db::open(store.clone()).await.unwrap();
        store.save(&State::default(), Some(0)).await.unwrap();

        let calls = std::sync::atomic::AtomicU32::new(0);
        db.update(|s| {
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            s.devices.clear();
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(store.load().await.unwrap().1, Some(2));
    }

    /// Between the commit and the confirmation of the first load the age is still unknown.
    #[tokio::test]
    async fn a_state_never_confirmed_is_not_reported_with_an_age() {
        let store = Arc::new(MemoryStore::default());
        let db = Db::from_copy(store, State::default(), 1, Duration::ZERO);
        db.commit(Arc::new(State::default()), Some(2));
        assert!(!db.current().from_copy);
        assert!(db.confirmed().is_none());
        db.confirm(Instant::now());
        assert_eq!(db.confirmed().unwrap().1, 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_restored_older_store_is_refused_by_a_running_replica() {
        let store = Arc::new(MemoryStore::default());
        let db = Db::open(store.clone()).await.unwrap();
        let push = |name: &'static str| {
            move |s: &mut State| {
                s.sessions.push(session(name));
                Ok::<_, anyhow::Error>(())
            }
        };
        for name in ["a", "b", "c"] {
            db.update(push(name)).await.unwrap();
        }
        store.restore(&State::default(), 1).await;
        tokio::time::advance(Duration::from_secs(60)).await;
        assert!(db.refresh().await.is_err());
        assert!(db.update(push("d")).await.is_err());
        assert_eq!(db.read().sessions.len(), 3, "what it knew stays in force");
        assert!(db.state_age() >= Duration::from_secs(60), "and the store counts as silent");
        assert!(store.load().await.unwrap().0.sessions.is_empty(), "nothing was written over it");
        assert_eq!(Db::open(store).await.unwrap().read().sessions.len(), 0, "a restart accepts it");
    }
}
