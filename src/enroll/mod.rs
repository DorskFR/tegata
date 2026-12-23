//! One-time links that install a device's certificate.

pub mod bundle;
mod link;
mod resource;
pub mod router;
mod service;
mod types;

pub use types::{Download, EnrollInfo, Enrollment, EnrollmentRecord};
