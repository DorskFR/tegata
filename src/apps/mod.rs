//! The hosts behind the gateway and the groups each one admits.

mod caller;
mod names;
mod resource;
pub mod router;
mod service;
mod types;

pub use caller::{Caller, CallerDevice, caller_device};
pub use names::{clean_groups, normalize_host};
pub use types::{AppRule, AppView, EVERYONE};
