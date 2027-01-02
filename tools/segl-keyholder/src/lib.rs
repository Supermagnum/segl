//! Test-only simulated key holder for encrypted disks (section 12.7).
#![forbid(unsafe_code)]

#[cfg(all(feature = "simulated", not(debug_assertions)))]
compile_error!("the simulated key holder is test-only");

#[cfg(feature = "simulated")]
pub mod loss;
#[cfg(feature = "simulated")]
pub mod sim;
