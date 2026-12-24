mod file;
mod memory;
mod openbao;
mod postgres;
mod slot;

use async_trait::async_trait;
pub use file::FileStore;
pub use memory::MemoryStore;
pub use openbao::OpenBaoSlot;
pub use postgres::{Address, PostgresSlot};
pub use slot::{Held, Slot, SlotStore, Status};

use crate::model::State;

/// Persists the whole state as one document; `version` enables compare-and-set.
#[async_trait]
pub trait Store: Send + Sync {
    async fn load(&self) -> anyhow::Result<(State, Option<u64>)>;
    async fn save(&self, state: &State, version: Option<u64>) -> Result<u64, SaveError>;
}

/// For a store that knows it got no answer.
#[derive(Debug, thiserror::Error)]
#[error("the state store does not answer")]
pub struct Away;

/// Whether the store gave no answer, as opposed to refusing or holding something unreadable:
/// a replica that is set up wrong must not come up on the saved copy and look healthy.
pub fn is_away(err: &anyhow::Error) -> bool {
    use crate::openbao::BaoError;
    err.chain().any(|cause| {
        cause.is::<Away>()
            || matches!(cause.downcast_ref(), Some(BaoError::Status(429 | 500.., _)))
            || cause
                .downcast_ref::<reqwest::Error>()
                .is_some_and(|e| e.is_timeout() || e.is_connect() || e.is_request() || e.is_body())
    })
}

#[derive(Debug, thiserror::Error)]
pub enum SaveError {
    #[error("state changed underneath")]
    Conflict,
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}
