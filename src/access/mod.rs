//! Who may reach which app: the gateway's checks, and the service identities next to the devices.

mod caller;
mod identities;
mod resource;
pub mod router;
mod service;
mod types;

pub(crate) use caller::{forwarded_ip, xfcc_hash};
pub use identities::{Hosts, Identities, ServiceIdentity};
pub use types::{AuthzDecision, DenyReason};
