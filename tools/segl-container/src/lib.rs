#![forbid(unsafe_code)]

pub mod armor;
pub mod cbor;
pub mod cli;
pub mod container;
pub mod error;
pub mod keys;
pub mod keys_create;
pub mod manifest;
pub mod openpgp;
pub mod pack;
pub mod policy;
pub mod policy_encode;
pub mod registry;
pub mod source;
pub mod verify;

#[cfg(all(test, feature = "test-signing"))]
mod t4;

pub use error::{Error, Result};
pub use registry::{BuildKind, Registry};

pub const VERSION: &str = "0.7.0";
pub const MAX_MANIFEST: usize = 262_144;
pub const MAX_SIGS: usize = 262_144;
pub const MAX_POLICY: usize = 262_144;
pub const MAX_SIG_COUNT: u32 = 8;
