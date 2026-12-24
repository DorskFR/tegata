//! What the gateway trusts: the CA, its revocation list, and publishing both.

pub mod ca;
mod kube;
mod service;

pub use kube::{ConfigMapWriter, SecretShelf};
