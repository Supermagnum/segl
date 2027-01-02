#![forbid(unsafe_code)]

pub mod armor;
#[path = "../../build_record.rs"]
mod build_record;
pub mod cbor;
pub mod cli;
pub mod container;
pub mod error;
#[path = "../../pair_format.rs"]
pub mod format;
#[cfg(feature = "test-signing")]
pub mod helper;
pub mod keys;
#[cfg(feature = "test-signing")]
pub mod load;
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

include!("../../version.rs");
pub const MAX_MANIFEST: usize = 262_144;
/// Fixed, so that the whole header can be signed (`K17`).
pub const SIGS_LEN: usize = 32_768;
pub const MAX_POLICY: usize = 262_144;
/// `B6`.
pub const MAX_CONTAINER: u64 = 256 << 20;
pub const MAX_SIG_COUNT: u32 = 8;

pub fn sha3_512(b: &[u8]) -> [u8; 64] {
    format::sha3_512(&[b])
}
