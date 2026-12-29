//! A place that holds the one state document, and moving the state from one to another while
//! replicas run on both.

use std::sync::{Arc, Mutex, PoisonError};

use anyhow::{bail, ensure};
use async_trait::async_trait;

use super::{Away, SaveError, Store};
use crate::backup::Shelf;
use crate::model::State;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Active,
    /// Copied here, not in use before the source is marked as moved.
    Arriving,
    /// In use elsewhere since.
    Moved,
}

#[derive(Clone, Debug)]
pub struct Held {
    pub state: State,
    pub version: u64,
    pub status: Status,
    /// Changes with every write to this place, whatever was written.
    pub guard: u64,
}

#[async_trait]
pub trait Slot: Send + Sync {
    fn name(&self) -> &'static str;
    async fn look(&self) -> anyhow::Result<Option<Held>>;
    /// The new guard, or `None` when `guard` is no longer the current one. 0: nothing is here.
    async fn put(
        &self,
        state: &State,
        version: u64,
        status: Status,
        guard: u64,
    ) -> anyhow::Result<Option<u64>>;
}

const ATTEMPTS: u32 = 20;

/// Reads that contradict each other because another replica wrote between them.
const DOUBTS: u32 = 3;
const PAUSE: std::time::Duration = std::time::Duration::from_millis(50);
/// Sessions coming and going raise the version without renewing the copy, so it may be behind.
const COPY_LAG: u64 = 100_000;

/// Whether an empty store means a fresh start. A saved copy says there was a state before.
async fn is_fresh(place: Option<&dyn Shelf>) -> anyhow::Result<bool> {
    match place {
        Some(place) => Ok(place.get().await?.0.is_none()),
        None => Ok(true),
    }
}

/// Makes `to` the place in use. Every step is a compare-and-set, and the source stops being
/// active before the target starts, so no write is lost and no two replicas write apart. It can
/// break off anywhere and be run again, by several replicas at once and in both directions: an
/// unfinished move the other way is finished first, never turned around halfway.
pub async fn settle(
    from: &dyn Slot,
    to: &dyn Slot,
    place: Option<&dyn Shelf>,
) -> anyhow::Result<()> {
    let mut doubts = 0;
    for _ in 0..ATTEMPTS {
        let there = match to.look().await {
            Ok(there) => there,
            Err(err) => {
                // Not a silence to sit out: replicas that can write must not be replaced.
                if matches!(from.look().await, Ok(Some(h)) if h.status == Status::Active) {
                    bail!("{} is still in use and {} fails: {err:#}", from.name(), to.name());
                }
                return Err(err);
            }
        };
        if there.as_ref().is_some_and(|t| t.status == Status::Active) {
            match from.look().await {
                Ok(Some(h)) if h.status == Status::Active => {
                    doubts += 1;
                    ensure!(
                        doubts < DOUBTS,
                        "{} and {} both hold a state in use",
                        from.name(),
                        to.name()
                    );
                    tokio::time::sleep(PAUSE).await;
                    continue;
                }
                Ok(_) => {}
                Err(err) => tracing::warn!(
                    place = from.name(),
                    error = format!("{err:#}"),
                    "cannot look at the place the state is not in"
                ),
            }
            return Ok(());
        }
        let here = from.look().await?;
        let guard = there.as_ref().map_or(0, |t| t.guard);
        match (here, there) {
            (None, None) => {
                let (to_name, from_name) = (to.name(), from.name());
                ensure!(
                    is_fresh(place).await?,
                    "{to_name} and {from_name} hold no state, but there is a saved copy of one"
                );
                to.put(&State::default(), 1, Status::Active, 0).await?;
            }
            (Some(h), _) if h.status == Status::Active => {
                if to.put(&h.state, h.version, Status::Arriving, guard).await?.is_some() {
                    from.put(&h.state, h.version, Status::Moved, h.guard).await?;
                }
            }
            (Some(h), Some(t))
                if h.status == Status::Arriving
                    && t.status == Status::Moved
                    && t.version == h.version =>
            {
                from.put(&h.state, h.version + 1, Status::Active, h.guard).await?;
            }
            (Some(h), Some(t))
                if h.status == Status::Moved
                    && t.status == Status::Arriving
                    && t.version == h.version =>
            {
                if to.put(&t.state, t.version + 1, Status::Active, t.guard).await?.is_some() {
                    tracing::warn!(from = from.name(), to = to.name(), "the state has moved");
                }
            }
            _ => {
                doubts += 1;
                ensure!(
                    doubts < DOUBTS,
                    "neither {} nor {} holds a state in use, and no move explains it",
                    to.name(),
                    from.name()
                );
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(rand::random_range(5..50))).await;
    }
    bail!("moving the state kept being interrupted")
}

/// For a lost database: takes the state from the saved copy, which knows every device and
/// revocation but no session or install link. Does nothing while the place is in use.
async fn revive(
    slot: &dyn Slot,
    copy: impl AsyncFnOnce() -> anyhow::Result<(State, u64)>,
) -> anyhow::Result<()> {
    let there = slot.look().await?;
    if there.as_ref().is_some_and(|t| t.status == Status::Active) {
        return Ok(());
    }
    let (state, version) = copy().await?;
    let guard = there.map_or(0, |t| t.guard);
    if slot.put(&state, version + COPY_LAG, Status::Active, guard).await?.is_some() {
        tracing::warn!(to = slot.name(), version, "the state was taken from the saved copy");
    }
    Ok(())
}

/// The state in one place, moved there first when `source` still has it.
pub struct SlotStore {
    slot: Arc<dyn Slot>,
    source: Option<Arc<dyn Slot>>,
    place: Option<Arc<dyn Shelf>>,
    /// The state is taken from the saved copy unless the place is in use.
    rescue: bool,
    /// Version and guard as last read or written.
    last: Mutex<Option<(u64, u64)>>,
}

impl SlotStore {
    pub fn new(
        slot: Arc<dyn Slot>,
        source: Option<Arc<dyn Slot>>,
        place: Option<Arc<dyn Shelf>>,
    ) -> Self {
        Self { slot, source, place, rescue: false, last: Mutex::new(None) }
    }

    /// For a lost database, see `revive`.
    pub fn from_copy(slot: Arc<dyn Slot>, place: Arc<dyn Shelf>) -> Self {
        Self { slot, source: None, place: Some(place), rescue: true, last: Mutex::new(None) }
    }

    fn last(&self) -> std::sync::MutexGuard<'_, Option<(u64, u64)>> {
        self.last.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[async_trait]
impl Store for SlotStore {
    async fn load(&self) -> anyhow::Result<(State, Option<u64>)> {
        // Only before the first success: a replica that saw the state leave must not fetch it back.
        let first = self.last().is_none();
        if first && let Some(source) = &self.source {
            settle(source.as_ref(), self.slot.as_ref(), self.place.as_deref()).await?;
        }
        if first
            && self.rescue
            && let Some(place) = &self.place
        {
            let copy = async || {
                let now = time::OffsetDateTime::now_utc();
                let (copy, _) =
                    crate::backup::load(place.as_ref(), now, std::time::Duration::MAX).await?;
                Ok((copy.state, copy.version))
            };
            revive(self.slot.as_ref(), copy).await?;
        }
        let name = self.slot.name();
        let Some(held) = self.slot.look().await? else {
            let known = self.last().is_some_and(|(version, _)| version > 0);
            let fresh = self.source.is_none() && !known && is_fresh(self.place.as_deref()).await?;
            ensure!(fresh, "{name} holds no state, but there was one");
            *self.last() = Some((0, 0));
            return Ok((State::default(), Some(0)));
        };
        if held.status != Status::Active {
            // Left behind by a move, a running replica goes on with what it knows until it is
            // replaced. One that starts here is set up wrong and must not look healthy.
            ensure!(!first, "the state has moved away from {name}");
            return Err(anyhow::Error::from(Away)
                .context(format!("the state is no longer in use in {name}")));
        }
        *self.last() = Some((held.version, held.guard));
        Ok((held.state, Some(held.version)))
    }

    async fn save(&self, state: &State, version: Option<u64>) -> Result<u64, SaveError> {
        let Some((last, guard)) = *self.last() else { return Err(SaveError::Conflict) };
        if version != Some(last) {
            return Err(SaveError::Conflict);
        }
        let next = last + 1;
        let written = self.slot.put(state, next, Status::Active, guard).await?;
        let guard = written.ok_or(SaveError::Conflict)?;
        *self.last() = Some((next, guard));
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    use rand::rngs::StdRng;
    use rand::{RngExt, SeedableRng};

    use super::*;

    type Cell = Arc<Mutex<Option<Held>>>;

    /// Dies after a given number of calls, before or after the last one took effect.
    struct Flaky {
        name: &'static str,
        held: Cell,
        budget: Arc<Mutex<(u32, bool)>>,
        other: Cell,
    }

    impl Flaky {
        async fn dawdle(&self) {
            for _ in 0..rand::random_range(0..4) {
                tokio::task::yield_now().await;
            }
        }

        fn spend(&self) -> anyhow::Result<bool> {
            let mut budget = self.budget.lock().unwrap();
            if budget.0 == 0 {
                return Err(Away.into());
            }
            budget.0 -= 1;
            Ok(budget.0 == 0 && budget.1)
        }
    }

    #[async_trait]
    impl Slot for Flaky {
        fn name(&self) -> &'static str {
            self.name
        }

        async fn look(&self) -> anyhow::Result<Option<Held>> {
            self.dawdle().await;
            self.spend()?;
            Ok(self.held.lock().unwrap().clone())
        }

        async fn put(
            &self,
            state: &State,
            version: u64,
            status: Status,
            guard: u64,
        ) -> anyhow::Result<Option<u64>> {
            self.dawdle().await;
            let lose_the_answer = self.spend()?;
            let mut held = self.held.lock().unwrap();
            if held.as_ref().map_or(0, |h| h.guard) != guard {
                return Ok(None);
            }
            *held = Some(Held { state: state.clone(), version, status, guard: guard + 1 });
            drop(held);
            if status == Status::Active {
                assert!(!active(&self.other), "two places in use");
            }
            anyhow::ensure!(!lose_the_answer, Away);
            Ok(Some(guard + 1))
        }
    }

    fn slot(name: &'static str, [held, other]: [&Cell; 2], calls: u32, late: bool) -> Arc<Flaky> {
        Arc::new(Flaky {
            name,
            held: held.clone(),
            budget: Arc::new(Mutex::new((calls, late))),
            other: other.clone(),
        })
    }

    fn active(cell: &Cell) -> bool {
        cell.lock().unwrap().as_ref().is_some_and(|h| h.status == Status::Active)
    }

    fn named(name: &str) -> crate::account::SessionRecord {
        crate::account::SessionRecord {
            token_hash: name.into(),
            expires_at: time::OffsetDateTime::UNIX_EPOCH,
            passkey_id: None,
            authenticated_at: None,
        }
    }

    /// Replicas on the old and the new place, in both directions, dying at random calls. After
    /// every step at most one place is in use, and every acknowledged write is still there.
    #[tokio::test(start_paused = true)]
    async fn no_acknowledged_write_is_lost_whoever_dies_while_moving() {
        let mut rng = StdRng::seed_from_u64(44);
        let (mut moves, mut deaths) = (0, 0);
        for round in 0..400 {
            let old =
                Held { state: State::default(), version: 100, status: Status::Active, guard: 7 };
            let cells: [Cell; 2] = [Arc::new(Mutex::new(Some(old))), Cell::default()];
            let acknowledged = Arc::new(Mutex::new(Vec::new()));
            for step in 0..6 {
                let mut running = tokio::task::JoinSet::new();
                for replica in 0..3 {
                    let to = usize::from(rng.random_bool(0.6));
                    let steps = if rng.random_bool(0.5) { rng.random_range(1..14) } else { 500 };
                    let late = rng.random_bool(0.5);
                    let places = [
                        slot("a", [&cells[0], &cells[1]], steps, late),
                        slot("b", [&cells[1], &cells[0]], steps, late),
                    ];
                    let acknowledged = acknowledged.clone();
                    let name = format!("{round}-{step}-{replica}");
                    running.spawn(async move {
                        let store =
                            SlotStore::new(places[to].clone(), Some(places[1 - to].clone()), None);
                        let db = crate::db::Db::open(Arc::new(store)).await?;
                        for n in 0..3 {
                            let name = format!("{name}-{n}");
                            db.update(|s| {
                                s.sessions.push(named(&name));
                                Ok::<_, anyhow::Error>(())
                            })
                            .await?;
                            acknowledged.lock().unwrap().push(name);
                        }
                        anyhow::Ok(())
                    });
                }
                while let Some(end) = running.join_next().await {
                    assert!(!(active(&cells[0]) && active(&cells[1])), "two places in use");
                    if end.unwrap().is_err() {
                        deaths += 1;
                    }
                }
            }
            let (a, b) = (
                slot("a", [&cells[0], &cells[1]], 500, false),
                slot("b", [&cells[1], &cells[0]], 500, false),
            );
            let store = SlotStore::new(b, Some(a), None);
            let (state, version) = store.load().await.expect("it can always be finished");
            moves += 1;
            assert!(version.unwrap() >= 101, "versions go on");
            for name in acknowledged.lock().unwrap().iter() {
                assert!(
                    state.sessions.iter().any(|s| &s.token_hash == name),
                    "round {round}: {name} was acknowledged and is gone"
                );
            }
        }
        assert!(moves == 400 && deaths > 500, "{moves} moves, {deaths} deaths");
    }

    #[tokio::test(start_paused = true)]
    async fn a_lost_place_is_an_error_and_never_an_empty_state() {
        let old = Held { state: State::default(), version: 5, status: Status::Moved, guard: 6 };
        let (a, b) = (Arc::new(Mutex::new(Some(old))), Cell::default());
        let store = SlotStore::new(
            slot("b", [&b, &a], 99, false),
            Some(slot("a", [&a, &b], 99, false)),
            None,
        );
        let err = store.load().await.unwrap_err();
        assert!(!crate::store::is_away(&err), "it must not start on the copy either: {err}");
        assert!(b.lock().unwrap().is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn a_lost_database_is_replaced_by_the_copy_but_a_living_state_is_not() {
        let old = Held { state: State::default(), version: 5, status: Status::Moved, guard: 6 };
        let (a, b) = (Arc::new(Mutex::new(Some(old))), Cell::default());
        let place = slot("a", [&a, &b], 99, false);
        let copy = async || {
            let mut state = State::default();
            state.sessions.push(named("from the copy"));
            Ok((state, 90))
        };
        revive(place.as_ref(), copy).await.unwrap();
        let held = a.lock().unwrap().clone().unwrap();
        assert_eq!((held.status, held.state.sessions.len()), (Status::Active, 1));
        assert!(held.version > 90 + 1000, "ahead of whatever a replica may still know");
        revive(place.as_ref(), async || panic!("not even asked for")).await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_replica_left_behind_is_cut_off_and_does_not_fetch_the_state_back() {
        let old = Held { state: State::default(), version: 5, status: Status::Active, guard: 6 };
        let (a, b) = (Arc::new(Mutex::new(Some(old))), Cell::default());
        let left = SlotStore::new(
            slot("a", [&a, &b], 99, false),
            Some(slot("b", [&b, &a], 99, false)),
            None,
        );
        let (state, version) = left.load().await.unwrap();
        let next = SlotStore::new(
            slot("b", [&b, &a], 99, false),
            Some(slot("a", [&a, &b], 99, false)),
            None,
        );
        assert_eq!(next.load().await.unwrap().1, Some(6));
        assert!(matches!(left.save(&state, version).await, Err(SaveError::Conflict)));
        assert!(crate::store::is_away(&left.load().await.unwrap_err()));
        assert!(active(&b) && !active(&a));
    }

    /// A move breaks off in the middle, then replicas of both settings start at the same time.
    #[tokio::test(start_paused = true)]
    async fn opposite_moves_at_once_never_leave_two_places_in_use() {
        for _ in 0..3000 {
            let held = |status| Held { state: State::default(), version: 9, status, guard: 3 };
            let a: Cell = Arc::new(Mutex::new(Some(held(Status::Moved))));
            let b: Cell = Arc::new(Mutex::new(Some(held(Status::Arriving))));
            let mut running = tokio::task::JoinSet::new();
            for back in [false, true, false, true] {
                let (a, b) = (slot("a", [&a, &b], 500, false), slot("b", [&b, &a], 500, false));
                running.spawn(async move {
                    let (from, to) = if back { (b, a) } else { (a, b) };
                    // Outrun too often it gives up, and its replica starts again.
                    while let Err(err) = settle(from.as_ref(), to.as_ref(), None).await {
                        assert!(err.to_string().contains("kept being interrupted"), "{err:#}");
                    }
                });
            }
            while let Some(end) = running.join_next().await {
                end.unwrap();
            }
            assert!(active(&a) != active(&b), "exactly one is in use");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_wrong_target_does_not_replace_replicas_that_can_write() {
        let held = |status| Held { state: State::default(), version: 9, status, guard: 3 };
        for (status, silence) in [(Status::Active, false), (Status::Moved, true)] {
            let (a, b) = (Arc::new(Mutex::new(Some(held(status)))), Cell::default());
            let (old, dead) = (slot("a", [&a, &b], 99, false), slot("b", [&b, &a], 0, false));
            let err = SlotStore::new(dead, Some(old), None).load().await.unwrap_err();
            assert_eq!(crate::store::is_away(&err), silence, "{status:?}: {err:#}");
        }
        let a = Arc::new(Mutex::new(Some(held(Status::Moved))));
        let forgotten = SlotStore::new(slot("a", [&a, &Cell::default()], 99, false), None, None);
        assert!(!crate::store::is_away(&forgotten.load().await.unwrap_err()));
    }

    #[tokio::test(start_paused = true)]
    async fn two_states_in_use_are_refused() {
        let held =
            || Held { state: State::default(), version: 9, status: Status::Active, guard: 3 };
        let (a, b) = (Arc::new(Mutex::new(Some(held()))), Arc::new(Mutex::new(Some(held()))));
        let nowhere = Cell::default();
        let (a, b) = (slot("a", [&a, &nowhere], 99, false), slot("b", [&b, &nowhere], 99, false));
        let err = SlotStore::new(b, Some(a), None).load().await.unwrap_err();
        assert!(err.to_string().contains("both"), "{err}");
    }

    #[tokio::test(start_paused = true)]
    async fn nothing_stored_is_a_fresh_start_only_without_a_copy() {
        let shelf = Arc::new(crate::backup::MemoryShelf::default());
        for saved in [false, true] {
            if saved {
                assert!(shelf.put("anything", "0").await.unwrap());
            }
            for paired in [false, true] {
                let (a, b) = (Cell::default(), Cell::default());
                let source: Option<Arc<dyn Slot>> =
                    if paired { Some(slot("a", [&a, &b], 99, false)) } else { None };
                let to = slot("b", [&b, &a], 99, false);
                let store = SlotStore::new(to, source, Some(shelf.clone()));
                match store.load().await {
                    Ok((state, _)) => assert!(!saved && state.passkeys.is_empty()),
                    Err(err) => assert!(saved && !crate::store::is_away(&err), "{err:#}"),
                }
            }
        }
    }

    /// OpenBao is away as well when the replica starts, and comes back later.
    #[tokio::test(start_paused = true)]
    async fn the_rescue_is_tried_again_until_the_place_answers() {
        let mut state: State =
            serde_json::from_str(include_str!("../../tests/fixtures/state-0.13.4.json")).unwrap();
        let clock = crate::clock::system();
        let dir = std::env::temp_dir().join(format!("tegata-rescue-{}", uuid::Uuid::new_v4()));
        let ca = crate::trust::ca::LocalCa::open(dir.clone(), "test CA", clock.clone());
        let ca = ca.await.unwrap();
        state.default_deny = true;
        let copy = crate::backup::StateCopy::new(
            &state,
            70,
            clock.now(),
            crate::trust::ca::Ca::ca_pem(&ca),
        );
        std::fs::remove_dir_all(dir).unwrap();
        let shelf = Arc::new(crate::backup::MemoryShelf::default());
        assert!(shelf.put(&copy.seal().unwrap(), "0").await.unwrap());

        let old = Held { state: State::default(), version: 5, status: Status::Moved, guard: 6 };
        let (a, b) = (Arc::new(Mutex::new(Some(old))), Cell::default());
        let place = slot("a", [&a, &b], 0, false);
        let store = SlotStore::from_copy(place.clone(), shelf);
        assert!(crate::store::is_away(&store.load().await.unwrap_err()));
        *place.budget.lock().unwrap() = (99, false);
        let (rescued, version) = store.load().await.unwrap();
        assert_eq!(rescued.devices.len(), state.devices.len());
        assert!(version.unwrap() > 70);
    }
}
