//! The admin's passkeys and sessions.

mod caller;
mod ceremonies;
mod cookies;
mod credentials;
mod resource;
pub mod router;
mod service;
mod types;

pub use caller::{Admin, ClientAddress};
pub use ceremonies::CeremonyRecord;
pub use cookies::SESSION_COOKIE;
pub use service::{Auth, STEP_UP};
pub use types::{PasskeyRecord, PasskeyView, SessionRecord, SessionView};
