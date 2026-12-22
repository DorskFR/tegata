//! Devices and their certificates, from the first install link to the last revocation.

mod resource;
pub mod router;
mod service;
mod types;

pub use types::{
    CertRecord, CertState, CertView, Created, Device, DeviceStatus, DeviceView, RetiredCert, Seen,
};
